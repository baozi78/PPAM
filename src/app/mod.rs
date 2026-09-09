use crate::config;
mod common;
pub(crate) mod error;
pub(crate) mod response;
mod server;
pub(crate) mod utils;

use axum::Router;
// use sea_orm::DatabaseConnection;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Debug, Clone)]
pub struct AppState {
    pub user_cache: Arc<RwLock<HashMap<String, String>>>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            /* db,*/ user_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

pub async fn run(router: Router<AppState>) -> anyhow::Result<()> {
    // let db = database::init().await?;
    let state = AppState::new();
    crate::api::server::init_server_state().await?;
    let server = server::Server::new(config::get().server());
    server.start(state, router).await
}
