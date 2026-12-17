//! A kubeconfig whose client key is no key but a slot of the node's custodian (`custodian:<slot>`, in its
//! `client-key-data` or the file its `client-key` names): the client presents the slot's certificate and signs each
//! handshake through the custodian (github.com/daveman1010221/custodian), so kube-nftpolicy holds no key. The client is
//! put together as kube's own is, with its TLS made here: the cluster's authority to trust, the custodian's resolver to
//! present, and kube's layers for the server's address and any token.

use std::io::Read as _;
use std::sync::Arc;

use anyhow::Context as _;
use base64::Engine as _;
use custodian::client::Client as Custodian;
use custodian::rustls::{ClientCertificate, slot_of};
use hyper_util::rt::TokioExecutor;
use kube::client::ConfigExt as _;
use secrecy::ExposeSecret as _;
use tower::ServiceExt as _;

/// The custodian slot `config`'s client key names, if it names one rather than being a key.
pub fn slot(config: &kube::Config) -> Option<String> {
    let auth = &config.auth_info;
    if let Some(data) = &auth.client_key_data {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(data.expose_secret().trim())
            .ok()?;
        return slot_of(&decoded);
    }
    let path = auth.client_key.as_ref()?;
    // Only its beginning: a real key file is not taken into memory to be looked at.
    let mut head = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(128)
        .read_to_end(&mut head)
        .ok()?;
    slot_of(&head)
}

/// A client of `config`'s API server presenting the custodian's `slot`.
pub fn client(config: kube::Config, slot: &str) -> anyhow::Result<kube::Client> {
    let mut roots = rustls::RootCertStore::empty();
    for der in config.root_cert.iter().flatten() {
        roots
            .add(der.clone().into())
            .context("the cluster's authority")?;
    }
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(ClientCertificate::new(Custodian::default(), slot)));
    let mut https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only();
    if let Some(name) = &config.tls_server_name {
        let name =
            rustls::pki_types::ServerName::try_from(name.clone()).context("the server name")?;
        https = https.with_server_name_resolver(hyper_rustls::FixedServerNameResolver::new(name));
    }
    let http: hyper_util::client::legacy::Client<_, kube::client::Body> =
        hyper_util::client::legacy::Client::builder(TokioExecutor::new())
            .build(https.enable_http1().build());
    let service = tower::ServiceBuilder::new()
        .layer(config.base_uri_layer())
        .option_layer(config.auth_layer()?)
        .service(http.map_err(tower::BoxError::from));
    Ok(kube::Client::new(service, config.default_namespace))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(user: &str) -> kube::Config {
        let text = format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    server: https://10.77.1.2:6443\n  name: k\ncontexts:\n- \
             context:\n    cluster: k\n    user: u\n  name: c\ncurrent-context: c\nusers:\n- name: u\n  user:\n{user}"
        );
        let kubeconfig = kube::config::Kubeconfig::from_yaml(&text).unwrap();
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(kube::Config::from_custom_kubeconfig(
                kubeconfig,
                &Default::default(),
            ))
            .unwrap()
    }

    fn b64(text: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(text)
    }

    #[test]
    fn a_reference_in_the_kubeconfig_names_its_slot() {
        let user = format!(
            "    client-certificate-data: {}\n    client-key-data: {}\n",
            b64("a certificate"),
            b64("custodian:kube-nftpolicy\n")
        );
        assert_eq!(slot(&config(&user)).as_deref(), Some("kube-nftpolicy"));
    }

    #[test]
    fn a_reference_in_a_key_file_names_its_slot() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("kube-nftpolicy.key");
        std::fs::write(&key, "custodian:kube-nftpolicy\n").unwrap();
        let user = format!(
            "    client-certificate: /dev/null\n    client-key: {}\n",
            key.display()
        );
        assert_eq!(slot(&config(&user)).as_deref(), Some("kube-nftpolicy"));
    }

    #[test]
    fn a_real_key_names_no_slot() {
        let user = format!(
            "    client-certificate-data: {}\n    client-key-data: {}\n",
            b64("a certificate"),
            b64("-----BEGIN EC PRIVATE KEY-----\nMIGkAgEBBDA\n-----END EC PRIVATE KEY-----\n")
        );
        assert_eq!(slot(&config(&user)), None);
        assert_eq!(slot(&config("    token: abc\n")), None);
    }
}
