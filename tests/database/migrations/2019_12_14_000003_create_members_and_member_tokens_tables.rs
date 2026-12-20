use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("members", |table| {
            table.uuid("id").primary();
            table.string("email");
            table.string("status");
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("member_tokens", |table| {
            table.uuid("id").primary();
            table.uuid_morphs("tokenable");
            table.text("name");
            table.string("token").length(64).unique();
            table.text("abilities").nullable();
            table.string("device").nullable();
            table.timestamp("last_used_at").nullable();
            table.timestamp("expires_at").nullable().index();
            table.timestamps();
        })
        .await
}
