//! 场景累计测量端点（独立模块，与常规基准任务分离）
use crate::app::error::{ApiError, ApiResult};
use crate::app::response::ApiResponse;
use axum::{Router, debug_handler, routing};
use serde::Serialize;
use std::sync::{LazyLock, Mutex};

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ScenarioProgress {
    pub running: bool,
    pub stage: String,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct ScenarioJobState {
    running: bool,
    stage: String,
    last_error: Option<String>,
    result: Option<Vec<crate::test::scenario::ScenarioRow>>,
}

static SCENARIO_JOB: LazyLock<Mutex<ScenarioJobState>> =
    LazyLock::new(|| Mutex::new(ScenarioJobState::default()));

fn snapshot() -> ScenarioProgress {
    let j = SCENARIO_JOB.lock().unwrap();
    ScenarioProgress {
        running: j.running,
        stage: j.stage.clone(),
        last_error: j.last_error.clone(),
    }
}

pub fn create_router() -> Router<crate::app::AppState> {
    Router::new()
        .route("/run", routing::post(scenario_run))
        .route("/progress", routing::get(scenario_progress))
        .route("/result", routing::get(scenario_result))
}

#[debug_handler]
pub async fn scenario_run() -> ApiResult<ApiResponse<ScenarioProgress>> {
    {
        let mut job = SCENARIO_JOB.lock().unwrap();
        if job.running {
            return Err(ApiError::Biz("scenario job already running, wait for it".into()));
        }
        job.running = true;
        job.stage = "starting".to_string();
        job.last_error = None;
        job.result = None;
    }
    // 测量互斥：与常规基准任务互斥（两者共用方案标签池）
    if !crate::test::bench::try_claim_meas() {
        {
            let mut job = SCENARIO_JOB.lock().unwrap();
            job.running = false;
        }
        return Err(ApiError::Biz(
            "a measurement job (benchmark or scenario) is already running".into(),
        ));
    }
    let _handle = tokio::task::spawn_blocking(move || {
        let outcome = crate::test::scenario::run_scenarios();
        let mut job = SCENARIO_JOB.lock().unwrap();
        job.running = false;
        match outcome {
            Ok(rows) => {
                job.stage = "done".to_string();
                job.result = Some(rows);
            }
            Err(e) => {
                job.stage = "failed".to_string();
                job.last_error = Some(e.to_string());
            }
        }
        drop(job);
        crate::test::bench::release_meas();
    });
    Ok(ApiResponse::ok("started", Some(snapshot())))
}

#[debug_handler]
pub async fn scenario_progress() -> ApiResult<ApiResponse<ScenarioProgress>> {
    Ok(ApiResponse::ok("ok", Some(snapshot())))
}

#[debug_handler]
pub async fn scenario_result() -> ApiResult<ApiResponse<Option<Vec<crate::test::scenario::ScenarioRow>>>> {
    let j = SCENARIO_JOB.lock().unwrap();
    let (msg, data) = if j.running {
        ("pending", None)
    } else if let Some(ref r) = j.result {
        (
            if j.last_error.is_some() { "error" } else { "ok" },
            Some(Some(r.clone())),
        )
    } else {
        ("pending", None)
    };
    Ok(ApiResponse::ok(msg, data))
}
