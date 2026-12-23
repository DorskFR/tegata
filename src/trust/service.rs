use std::collections::BTreeMap;

use super::kube::older_crl;
use crate::app::App;

impl App {
    pub async fn trust_bundle(&self) -> anyhow::Result<BTreeMap<String, String>> {
        let mut ca = self.ca.ca_pem().trim().to_owned();
        for extra in &self.settings.extra_ca_pem {
            ca.push('\n');
            ca.push_str(extra.trim());
        }
        let mut crl = self.ca.crl_pem().await?.trim().to_owned();
        for extra in &self.settings.extra_crl_pem {
            crl.push('\n');
            crl.push_str(extra.trim());
        }
        ca.push('\n');
        crl.push('\n');
        Ok(BTreeMap::from([("ca.crt".to_owned(), ca), ("ca.crl".to_owned(), crl)]))
    }

    pub async fn publish_trust(&self) -> anyhow::Result<()> {
        let Some(writer) = &self.trust else { return Ok(()) };
        let _guard = self.publish_lock.lock().await;
        let bundle = self.trust_bundle().await?;
        if let Some(published) = writer.current("ca.crl").await?
            && bundle.get("ca.crl").is_some_and(|crl| older_crl(crl, &published))
        {
            tracing::info!("kept the published CRL, it is newer than the one fetched");
            return Ok(());
        }
        writer.apply(&bundle).await
    }

    pub async fn refresh_crl(&self) -> anyhow::Result<()> {
        self.ca.refresh_crl().await?;
        self.publish_trust().await
    }
}
