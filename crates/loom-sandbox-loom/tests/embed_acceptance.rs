//! End-to-end integration of `SandboxSession` adapters with `loom-embed`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use loom_core::{ContentBlock, Message, ModelEvent, ModelProvider, ModelRequest, ModelStream};
use loom_embed::{
    EmbeddingBuilder, ModelCapabilities, ModelCatalog, ModelInfo, RuntimeConfig, RuntimeHooks,
};
use loom_sandbox_core::{MockDriver, SandboxDriver, SandboxPolicy};
use loom_sandbox_loom::SandboxSession;

struct ScriptedProvider {
    responses: Mutex<VecDeque<Vec<ModelEvent>>>,
    requests: Mutex<Vec<String>>,
}

impl ScriptedProvider {
    fn new(responses: Vec<Vec<ModelEvent>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }
}

impl ModelProvider for ScriptedProvider {
    fn name(&self) -> &str {
        "scripted"
    }

    fn stream(&self, request: ModelRequest) -> ModelStream {
        self.requests
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(format!("{request:?}"));
        let events = self
            .responses
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .pop_front()
            .unwrap_or_default();
        Box::pin(futures::stream::iter(events))
    }
}

fn capabilities() -> ModelCapabilities {
    ModelCapabilities {
        context_window: 32_000,
        max_output_tokens: 2_000,
        tool_call: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn embedded_session_runs_sandboxed_tools_and_exposes_control_surfaces() {
    let ws = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let session = SandboxSession::start(
        Arc::new(MockDriver::new()) as Arc<dyn SandboxDriver>,
        SandboxPolicy::workspace_default(ws.path()),
        state.path(),
        "embed-sandbox",
    )
    .await
    .unwrap();

    let provider = Arc::new(ScriptedProvider::new(vec![
        vec![ModelEvent::Message(Message::assistant(vec![
            ContentBlock::tool_call(
                "call-1",
                "bash",
                serde_json::json!({"command": "echo embedded-sandbox"}),
            ),
        ]))],
        vec![ModelEvent::Message(Message::assistant_text("done"))],
    ]));

    let mut catalog = ModelCatalog::new();
    catalog.insert(ModelInfo::new("sandbox-model", "scripted", capabilities()));
    let hooks = RuntimeHooks::default()
        .with_permission_overlay(Arc::new(session.permission_overlay()))
        .with_host_ui_descriptors(session.ui_descriptors_provider())
        .with_command_specs([session.command_spec()]);

    let mut embedded = EmbeddingBuilder::new(ws.path())
        .with_state_dir_name(".loom-sandbox-embed")
        .with_config(RuntimeConfig {
            model: Some("sandbox-model".into()),
            provider: Some("scripted".into()),
            ..RuntimeConfig::default()
        })
        .with_provider(provider.clone())
        .with_model_catalog(catalog)
        .with_hooks(hooks)
        .with_tools_config(session.base_tools_config())
        .build_session()
        .expect("embedded session builds with sandbox hooks");

    let reason = embedded
        .run_prompt_with_events("run sandboxed command", &mut |_event| {})
        .await
        .expect("prompt turn");
    let _ = reason;

    // The bash tool ran through the mock sandbox driver; the tool result sent
    // back to the model carries the sandbox execution marker.
    let requests = provider.requests();
    assert_eq!(requests.len(), 2, "expected tool-call turn plus final turn");
    assert!(
        requests[1].contains("mock-exec: echo embedded-sandbox"),
        "tool output missing from follow-up request: {}",
        requests[1]
    );

    // Host control surfaces are registered: /sandbox command and footer UI
    // descriptor provider are live on the embedded runtime.
    let (descriptors, _) = (session.ui_descriptors_provider())();
    assert_eq!(descriptors.len(), 1);
    assert!(descriptors[0].text.contains("[sandbox: mock | ws-write"));
    assert_eq!(session.command_spec().descriptor.name, "sandbox");
    session.destroy().await.unwrap();
}
