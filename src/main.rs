mod api;
mod app;
mod config;

mod credentials;
mod entity;
mod test;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    app::run(api::create_router()).await
}
