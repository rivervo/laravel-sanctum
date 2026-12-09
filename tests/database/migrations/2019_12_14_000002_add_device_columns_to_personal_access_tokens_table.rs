use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("personal_access_tokens", |table| {
            table.string("device_name").nullable();
            table.string("platform").default("unknown");
        })
        .await
}
