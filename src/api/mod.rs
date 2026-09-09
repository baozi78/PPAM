use crate::app::error::{ApiError, ApiResult};
use axum::Router;

pub(crate) mod server;
mod scenario;
mod test;
mod transaction;
mod user;

pub fn create_router() -> Router<crate::app::AppState> {
    Router::new()
        .nest(
            "/api",
            Router::new()
                .nest("/user", user::create_router())
                .nest("/transaction", transaction::create_router())
                .nest("/server", server::create_router())
                .nest("/test", test::create_router())
                .nest("/scenario", scenario::create_router())
                .fallback(async || -> ApiResult<()> { Err(ApiError::NotFound) }),
        )
        .method_not_allowed_fallback(async || -> ApiResult<()> { Err(ApiError::MethodNotAllowed) })
}
