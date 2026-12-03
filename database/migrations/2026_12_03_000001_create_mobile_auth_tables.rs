use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("mobile_auth_codes", |table| {
            table.id();
            table.string("code_hash").unique();
            table.string("user_id").index();
            table.string("redirect_uri");
            table.string("code_challenge");
            table.timestamp("expires_at").index();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("mobile_sessions", |table| {
            table.id();
            table.string("token_hash").unique();
            table.string("user_id").index();
            table.string("platform");
            table.string("device_name").nullable();
            table.string("user_agent").nullable();
            table.timestamp("expires_at").index();
            table.timestamps();
        })
        .await
}
