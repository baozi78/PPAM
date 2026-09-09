use crate::app::AppState;
use crate::config::ServerConfig;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use bytesize::ByteSize;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;
use tower_http::cors;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::NormalizePathLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::timeout::TimeoutLayer;

pub struct Server {
    config: &'static ServerConfig,
}

impl Server {
    pub fn new(config: &'static ServerConfig) -> Self {
        Self { config }
    }

    pub async fn start(&self, state: AppState, router: Router<AppState>) -> anyhow::Result<()> {
        let router = self.build_router(state, router);
        let port = self.config.port();
        let listener = TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
        Ok(())
    }

    fn build_router(&self, state: AppState, router: Router<AppState>) -> Router {
        let timeout =
            TimeoutLayer::with_status_code(StatusCode::NO_CONTENT, Duration::from_secs(120));
        let body_limit = DefaultBodyLimit::max(ByteSize::mib(100).as_u64() as usize);
        let cors = CorsLayer::new()
            .allow_origin(cors::Any)
            .allow_methods(cors::Any)
            .allow_headers(cors::Any)
            .allow_credentials(false)
            .max_age(Duration::from_secs(3600));
        let normalize_path = NormalizePathLayer::trim_trailing_slash();
        let serve_dir = ServeDir::new("./web/build")
            .not_found_service(ServeFile::new("./web/build/index.html"));

        Router::new()
            .merge(router)
            .fallback_service(serve_dir)
            .layer(timeout)
            .layer(body_limit)
            .layer(cors)
            .layer(normalize_path)
            .with_state(state)
    }
}
