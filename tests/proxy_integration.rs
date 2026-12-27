use axum::{
    body::Body,
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::StreamExt;
use ollama_bridge::{build_router, Config};
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    net::TcpListener,
    sync::{oneshot, Mutex},
};

#[derive(Clone)]
struct UpstreamState {
    streaming_release: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
}

async fn spawn_server(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    address
}

fn non_streaming_response(payload: &Value) -> Value {
    let mut response = json!({
        "id": "chatcmpl-test",
        "created": 1,
        "model": payload.get("model").cloned().unwrap_or_else(|| json!("test-model")),
        "choices": [{"message": {"role": "assistant", "content": "proxied"}, "finish_reason": "stop"}],
        "usage": {"completion_tokens": 1, "prompt_tokens": 1}
    });
    if payload.get("model").and_then(Value::as_str) == Some("json-tool") {
        response["choices"][0]["message"]["tool_calls"] = json!([{
            "id": "call-1",
            "type": "function",
            "function": {"name": "lookup", "arguments": "{\"city\":\"Paris\"}"}
        }]);
        response["choices"][0]["finish_reason"] = json!("tool_calls");
    }
    response
}

async fn upstream_chat(State(state): State<UpstreamState>, Json(payload): Json<Value>) -> Response {
    if payload.get("model").and_then(Value::as_str) == Some("json-only")
        || payload.get("model").and_then(Value::as_str) == Some("json-tool")
    {
        return Json(non_streaming_response(&payload)).into_response();
    }
    if payload.get("model").and_then(Value::as_str) == Some("redirect-me") {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::FOUND;
        response
            .headers_mut()
            .insert(header::LOCATION, "/v1/chat/completions".parse().unwrap());
        return response;
    }
    if payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let release = state.streaming_release.lock().await.take();
        let stream = async_stream::stream! {
            yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from_static(
                b"data: {\"choices\":[{\"delta\":{\"content\":\"hel\"}}]}\n\n",
            ));
            if let Some(release) = release {
                let _ = release.await;
            }
            let include_usage = payload
                .get("stream_options")
                .and_then(|options| options.get("include_usage"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let second = if payload.get("model").and_then(Value::as_str) == Some("usage-test") && !include_usage {
                bytes::Bytes::from_static(
                    b"data: {\"choices\":[{\"delta\":{\"content\":\"lo\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
                )
            } else {
                bytes::Bytes::from_static(
                    b"data: {\"choices\":[{\"delta\":{\"content\":\"lo\"},\"finish_reason\":\"stop\"}],\"usage\":{\"completion_tokens\":2,\"prompt_tokens\":3}}\n\ndata: [DONE]\n\n",
                )
            };
            yield Ok::<bytes::Bytes, std::io::Error>(second);
        };
        let mut response = Response::new(Body::from_stream(stream));
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, "text/event-stream".parse().unwrap());
        return response;
    }
    Json(non_streaming_response(&payload)).into_response()
}

async fn upstream_models() -> Json<Value> {
    Json(json!({"object":"list","data":[{"id":"test-model","object":"model"}]}))
}

fn upstream_app(release: oneshot::Receiver<()>) -> Router {
    Router::new()
        .route("/v1/chat/completions", post(upstream_chat))
        .route("/v1/models", get(upstream_models))
        .with_state(UpstreamState {
            streaming_release: Arc::new(Mutex::new(Some(release))),
        })
}

async fn proxy_config(upstream: SocketAddr) -> Config {
    Config {
        upstream: "custom".to_string(),
        base: format!("http://{upstream}/v1"),
        key_env: None,
        api_key: None,
        models: vec!["test-model".to_string()],
        default_model: "test-model".to_string(),
        timeout_secs: 10,
        allow_insecure_http: false,
        allow_remote: false,
        dns_pins: None,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn non_streaming_openai_and_ollama_chat_work() {
    let (_release_tx, release_rx) = oneshot::channel();
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;
    let base = format!("http://{proxy_addr}");

    let response = client()
        .post(format!("{base}/v1/chat/completions"))
        .json(&json!({"messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let data: Value = response.json().await.unwrap();
    assert_eq!(data["choices"][0]["message"]["content"], "proxied");
    assert_eq!(data["model"], "test-model");

    let response = client()
        .post(format!("{base}/api/chat"))
        .json(&json!({"messages":[{"role":"user","content":"hi"}],"stream":false}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let data: Value = response.json().await.unwrap();
    assert_eq!(data["message"]["content"], "proxied");
    assert_eq!(data["done"], true);
}

#[tokio::test]
async fn model_endpoints_work() {
    let (_release_tx, release_rx) = oneshot::channel();
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;
    let response = client()
        .get(format!("http://{proxy_addr}/v1/models"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let data: Value = response.json().await.unwrap();
    assert_eq!(data["data"][0]["id"], "test-model");

    let response = client()
        .get(format!("http://{proxy_addr}/api/tags"))
        .send()
        .await
        .unwrap();
    let data: Value = response.json().await.unwrap();
    assert_eq!(data["models"][0]["name"], "test-model");
}

#[tokio::test]
async fn untrusted_browser_and_dns_rebinding_requests_are_rejected() {
    let (_release_tx, release_rx) = oneshot::channel();
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;

    let response = client()
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header("Origin", "https://evil.example")
        .json(&json!({"messages":[]}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = client()
        .get(format!("http://{proxy_addr}/v1/models"))
        .header("Host", "rebind.example")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ollama_ndjson_streams_before_upstream_completes() {
    let (release_tx, release_rx) = oneshot::channel();
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;

    let response = client()
        .post(format!("http://{proxy_addr}/api/chat"))
        .json(&json!({"messages":[{"role":"user","content":"hi"}],"stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-ndjson"
    );

    let mut stream = response.bytes_stream();
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
        .await
        .expect("first NDJSON chunk should arrive before upstream completion")
        .unwrap()
        .unwrap();
    let first_text = String::from_utf8(first.to_vec()).unwrap();
    assert!(first_text.contains("\"content\":\"hel\""));
    assert!(first_text.contains("\"done\":false"));

    release_tx.send(()).unwrap();
    let mut rest = Vec::new();
    while let Some(chunk) = stream.next().await {
        rest.extend_from_slice(&chunk.unwrap());
    }
    let text = String::from_utf8(rest).unwrap();
    assert!(text.contains("\"content\":\"lo\""));
    assert!(text.contains("\"done\":true"));
    assert!(text.contains("\"eval_count\":2"));
}

#[tokio::test]
async fn openai_sse_streams_before_upstream_completes() {
    let (release_tx, release_rx) = oneshot::channel();
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;

    let response = client()
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .json(&json!({"messages":[{"role":"user","content":"hi"}],"stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );

    let mut stream = response.bytes_stream();
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
        .await
        .expect("first SSE chunk should arrive before upstream completion")
        .unwrap()
        .unwrap();
    let first_text = String::from_utf8(first.to_vec()).unwrap();
    assert!(first_text.contains("data:"));
    assert!(first_text.contains("hel"));
    release_tx.send(()).unwrap();
    let mut rest = Vec::new();
    while let Some(chunk) = stream.next().await {
        rest.extend_from_slice(&chunk.unwrap());
    }
    let text = String::from_utf8(rest).unwrap();
    assert!(text.contains("lo"));
    assert!(text.contains("[DONE]"));
}

#[tokio::test]
async fn generate_maps_prompt_to_openai_messages() {
    let (_release_tx, release_rx) = oneshot::channel();
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;
    let response = client()
        .post(format!("http://{proxy_addr}/api/generate"))
        .json(&json!({"prompt":"hello","system":"be terse","stream":false}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let data: Value = response.json().await.unwrap();
    assert_eq!(data["response"], "proxied");
    assert!(data.get("message").is_none());
}

#[tokio::test]
async fn upstream_redirects_are_not_followed() {
    let (_release_tx, release_rx) = oneshot::channel();
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;

    let response = client()
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .json(&json!({"model":"redirect-me","messages":[]}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
}

#[tokio::test]
async fn request_body_limit_is_enforced() {
    let (_release_tx, release_rx) = oneshot::channel();
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;
    let oversized = "x".repeat(1024 * 1024);
    let response = client()
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .json(&json!({"messages":[{"role":"user","content":oversized}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn json_only_upstream_is_synthesized_for_streaming_clients() {
    let (release_tx, release_rx) = oneshot::channel();
    drop(release_tx);
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;

    let response = client()
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .json(&json!({"model":"json-only","messages":[],"stream":true,"stream_options":{"include_usage":true}}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let text = response.text().await.unwrap();
    assert!(text.contains("chat.completion.chunk"));
    assert!(text.contains("proxied"));
    assert!(text.contains("data: [DONE]"));
    assert!(text.contains("\"choices\":[]"));
    assert!(text.contains("\"completion_tokens\":1"));

    let response = client()
        .post(format!("http://{proxy_addr}/api/chat"))
        .json(&json!({"model":"json-only","messages":[],"stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let text = response.text().await.unwrap();
    assert!(text.contains("\"content\":\"proxied\""));
    assert!(text.contains("\"done\":true"));
    let records: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let final_record = records
        .iter()
        .find(|value| value["done"] == true)
        .expect("final record");
    assert_eq!(final_record["message"]["content"], "");
}

#[tokio::test]
async fn openai_stream_options_are_forwarded() {
    let (release_tx, release_rx) = oneshot::channel();
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;

    let response = client()
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .json(&json!({
            "model":"usage-test",
            "messages":[],
            "stream":true,
            "stream_options":{"include_usage":true}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    release_tx.send(()).unwrap();
    let text = response.text().await.unwrap();
    assert!(text.contains("\"completion_tokens\":2"));
}

#[tokio::test]
async fn ollama_json_fallback_preserves_tool_calls_once() {
    let (release_tx, release_rx) = oneshot::channel();
    drop(release_tx);
    let upstream_addr = spawn_server(upstream_app(release_rx)).await;
    let proxy_addr = spawn_server(build_router(proxy_config(upstream_addr).await).unwrap()).await;

    let response = client()
        .post(format!("http://{proxy_addr}/api/chat"))
        .json(&json!({"model":"json-tool","messages":[],"tools":[],"stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let records: Vec<Value> = response
        .text()
        .await
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let tool_records: Vec<&Value> = records
        .iter()
        .filter(|value| value["message"]["tool_calls"].is_array())
        .collect();
    assert_eq!(tool_records.len(), 1);
    assert_eq!(
        tool_records[0]["message"]["tool_calls"][0]["function"]["arguments"],
        json!({"city":"Paris"})
    );
    let final_record = records
        .iter()
        .find(|value| value["done"] == true)
        .expect("final record");
    assert!(final_record["message"].get("tool_calls").is_none());
}
