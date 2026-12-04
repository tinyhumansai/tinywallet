#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use tinywallet_crypto::Chain;
use tinywallet_crypto::rpc::NetworkId;

fn network(chain: Chain, evm_chain_id: Option<u64>) -> NetworkId {
    NetworkId {
        chain,
        evm_chain_id,
    }
}

#[test]
fn network_names_round_trip_for_every_supported_chain() {
    for (crypto, bus) in [
        (Chain::Evm, tinywallet_bus::Chain::Evm),
        (Chain::Btc, tinywallet_bus::Chain::Btc),
        (Chain::Solana, tinywallet_bus::Chain::Solana),
        (Chain::Tron, tinywallet_bus::Chain::Tron),
    ] {
        let id = network(crypto, Some(137));
        let request = network_request(id, None).unwrap();
        assert_eq!(request.chain, bus);
        assert_eq!(request.evm_chain_id, Some(137));
        assert_eq!(network_id(&request).unwrap(), id);
        assert!(request.endpoint_url.is_some());
    }
}

#[test]
fn configured_rpc_override_uses_only_opaque_reference_while_default_is_module_selected() {
    use tinywallet_bus::wire::{RpcEndpointKey, SolanaCluster as BusSolanaCluster};

    let endpoints = ConfiguredEndpoints::new(tinywallet_bus::wire::Web3ConfigureRequest {
        solana_cluster: BusSolanaCluster::Devnet,
        overridden_endpoints: vec![RpcEndpointKey::Evm {
            network: tinywallet_bus::wire::EvmNetwork::BaseMainnet,
        }],
    })
    .unwrap();

    let default = network_request(network(Chain::Evm, Some(1)), Some(&endpoints)).unwrap();
    assert!(default.endpoint_ref.is_none());
    assert_eq!(
        default.endpoint_url.as_deref(),
        Some("https://ethereum-rpc.publicnode.com")
    );

    let overridden = network_request(network(Chain::Evm, Some(8453)), Some(&endpoints)).unwrap();
    assert!(overridden.endpoint_ref.is_some());
    assert!(overridden.endpoint_url.is_none());

    let solana_default = network_request(network(Chain::Solana, None), Some(&endpoints)).unwrap();
    assert_eq!(solana_default.endpoint_ref, None);
    assert_eq!(
        solana_default.endpoint_url.as_deref(),
        Some("https://api.devnet.solana.com")
    );
}

#[test]
fn rest_results_preserve_success_and_distinguish_transport_errors() {
    let network = network(Chain::Solana, None);
    assert_eq!(
        rest_result(
            network,
            ChainTransportResult::Ok {
                body: Value::String("response".to_string()),
            },
        )
        .unwrap(),
        "response"
    );
    let non_string = rest_result(
        network,
        ChainTransportResult::Ok {
            body: serde_json::json!({"unexpected": true}),
        },
    )
    .unwrap_err();
    assert!(matches!(non_string, TransportError::Rpc { .. }));
    let unreachable = rest_result(
        network,
        ChainTransportResult::Unreachable {
            message: "offline".to_string(),
        },
    )
    .unwrap_err();
    assert!(matches!(unreachable, TransportError::Unreachable { .. }));
    let rejected = rest_result(
        network,
        ChainTransportResult::RpcError {
            message: "invalid request".to_string(),
        },
    )
    .unwrap_err();
    assert!(matches!(rejected, TransportError::Rpc { .. }));
}

#[test]
fn default_endpoints_use_mainnet_and_report_default_source() {
    let endpoints = DefaultEndpoints;
    assert_ne!(endpoints.url(WalletChain::Evm, None), "");
    assert_ne!(
        endpoints.url(WalletChain::Evm, Some(EvmNetwork::PolygonMainnet)),
        ""
    );
    assert_ne!(endpoints.url(WalletChain::Solana, None), "");
    assert_eq!(endpoints.source(WalletChain::Evm, None), RpcSource::Default);
    assert_eq!(endpoints.solana_cluster(), SolanaCluster::Mainnet);
}

#[test]
fn configured_endpoints_select_cluster_and_only_issue_references_for_overrides() {
    use tinywallet_bus::wire::{RpcEndpointKey, SolanaCluster as BusSolanaCluster};

    let endpoints = ConfiguredEndpoints::new(tinywallet_bus::wire::Web3ConfigureRequest {
        solana_cluster: BusSolanaCluster::Devnet,
        overridden_endpoints: vec![RpcEndpointKey::Evm {
            network: tinywallet_bus::wire::EvmNetwork::BaseMainnet,
        }],
    })
    .unwrap();
    assert_eq!(endpoints.solana_cluster(), SolanaCluster::Devnet);
    assert_eq!(
        endpoints.source(WalletChain::Evm, Some(EvmNetwork::BaseMainnet)),
        RpcSource::EnvOverride
    );
    assert!(
        endpoints
            .endpoint_ref(WalletChain::Evm, Some(EvmNetwork::BaseMainnet))
            .is_some()
    );
    assert_eq!(
        endpoints.source(WalletChain::Evm, Some(EvmNetwork::EthereumMainnet)),
        RpcSource::Default
    );
    assert!(
        endpoints
            .endpoint_ref(WalletChain::Evm, Some(EvmNetwork::EthereumMainnet))
            .is_none()
    );
}

#[tokio::test]
async fn task_scopes_bind_quote_owner_and_consume_secret_once() {
    let owner = tinywallet_bus::wire::QuoteOwner {
        thread_id: "thread".to_string(),
        client_id: "client".to_string(),
    };
    assert_eq!(TaskQuoteScope.current_owner(), None);
    assert_eq!(
        with_quote_owner(Some(owner.clone()), async {
            TaskQuoteScope.current_owner()
        })
        .await,
        Some(LibraryQuoteOwner {
            thread_id: owner.thread_id,
            client_id: owner.client_id,
        })
    );

    let secret = SecretMaterial {
        mnemonic: "temporary phrase".to_string(),
        derivation_path: "m/44'/60'/0'/0/0".to_string(),
        chain: tinywallet_bus::Chain::Evm,
    };
    assert!(take_secret().is_err());
    let (first, second) = with_execution_context(
        None,
        secret,
        std::collections::BTreeMap::new(),
        None,
        async { (take_secret(), take_secret()) },
    )
    .await;
    assert_eq!(first.unwrap().mnemonic, "temporary phrase");
    assert!(second.is_err());
}

#[derive(Clone)]
struct TestHost {
    authorize: std::sync::Arc<std::sync::atomic::AtomicBool>,
    native_requests: std::sync::Arc<
        std::sync::Mutex<Vec<tinywallet_bus::wire::AuthorizeNativeWalletExecutionRequest>>,
    >,
    transport_requests: std::sync::Arc<std::sync::Mutex<Vec<ChainTransportRequest>>>,
}

#[tinybus::interface(name = "ai.tinyhumans.tinywallet.Host")]
impl TestHost {
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "TinyBus interface methods must be async even when this fixture returns immediately"
    )]
    async fn wallet_backend(
        &self,
        request: WalletBackendRequest,
    ) -> tinybus::Result<tinywallet_bus::wire::HostResponse> {
        use tinywallet_bus::wire::{HostResponse, WalletBackendResponse};
        let data = match request {
            WalletBackendRequest::Routes => serde_json::json!({"routes":["evm", "solana"]}),
            WalletBackendRequest::BridgeTransaction { body }
                if body.get("srcChainId") == Some(&serde_json::json!(7_565_164)) =>
            {
                serde_json::json!({
                    "request": body,
                    "tx": {"data":"deadbeef"}
                })
            }
            WalletBackendRequest::SwapTransaction { body }
            | WalletBackendRequest::BridgeTransaction { body } => serde_json::json!({
                "request": body,
                "tx": {"to":"0x0000000000000000000000000000000000000002", "data":"0x1234", "value":"0"}
            }),
        };
        Ok(HostResponse::WalletBackend(WalletBackendResponse { data }))
    }

    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "TinyBus interface methods must be async even when this fixture returns immediately"
    )]
    async fn wallet_accounts(&self) -> tinybus::Result<tinywallet_bus::wire::HostResponse> {
        use tinywallet_bus::wire::{HostResponse, WalletAccountInfo, WalletAccountsResponse};
        Ok(HostResponse::WalletAccounts(WalletAccountsResponse {
            configured: true,
            accounts: [
                (
                    tinywallet_bus::Chain::Evm,
                    "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
                    "m/44'/60'/0'/0/0",
                ),
                (tinywallet_bus::Chain::Btc, "bc1qfixture", "m/84'/0'/0'/0/0"),
                (
                    tinywallet_bus::Chain::Solana,
                    "solana-fixture",
                    "m/44'/501'/0'/0'",
                ),
                (
                    tinywallet_bus::Chain::Tron,
                    "tron-fixture",
                    "m/44'/195'/0'/0/0",
                ),
            ]
            .into_iter()
            .map(|(chain, address, derivation_path)| WalletAccountInfo {
                chain,
                address: address.to_string(),
                derivation_path: derivation_path.to_string(),
            })
            .collect(),
        }))
    }

    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "TinyBus interface methods must be async even when this fixture returns immediately"
    )]
    async fn chain_transport(
        &self,
        request: ChainTransportRequest,
    ) -> tinybus::Result<tinywallet_bus::wire::HostResponse> {
        use tinywallet_bus::wire::{ChainTransportResult, HostResponse};
        self.transport_requests
            .lock()
            .unwrap()
            .push(request.clone());
        let result = match request {
            ChainTransportRequest::JsonRpc {
                network,
                method,
                params,
            } => {
                let body = match method.as_str() {
                    "eth_chainId" => {
                        serde_json::json!(format!("0x{:x}", network.evm_chain_id.unwrap_or(1)))
                    }
                    "eth_gasPrice" => serde_json::json!("0x1"),
                    "eth_getTransactionCount" => serde_json::json!("0x0"),
                    "eth_estimateGas" => serde_json::json!("0x5208"),
                    "eth_sendRawTransaction" => serde_json::json!("0xfeedface"),
                    _ => serde_json::json!({"params": params}),
                };
                match method.as_str() {
                    "fixture_unreachable" => ChainTransportResult::Unreachable {
                        message: "offline fixture".to_string(),
                    },
                    "fixture_rpc_error" => ChainTransportResult::RpcError {
                        message: "rejected fixture".to_string(),
                    },
                    _ => ChainTransportResult::Ok { body },
                }
            }
            ChainTransportRequest::RestGet { .. } | ChainTransportRequest::RestPost { .. } => {
                ChainTransportResult::Ok {
                    body: serde_json::json!("rest response"),
                }
            }
        };
        Ok(HostResponse::ChainTransport(result))
    }

    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "TinyBus interface methods must be async even when this fixture returns immediately"
    )]
    async fn authorize_web3_execution(
        &self,
        _request: AuthorizeWeb3ExecutionRequest,
    ) -> tinybus::Result<tinywallet_bus::wire::HostResponse> {
        use tinywallet_bus::wire::{AuthorizationResult, HostResponse};
        Ok(HostResponse::Authorization(AuthorizationResult {
            approved: self.authorize.load(std::sync::atomic::Ordering::SeqCst),
            reason: Some("fixture decision".to_string()),
        }))
    }

    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "TinyBus interface methods must be async even when this fixture returns immediately"
    )]
    async fn authorize_native_wallet_execution(
        &self,
        request: tinywallet_bus::wire::AuthorizeNativeWalletExecutionRequest,
    ) -> tinybus::Result<tinywallet_bus::wire::HostResponse> {
        use tinywallet_bus::wire::{AuthorizationResult, HostResponse};
        self.native_requests.lock().unwrap().push(request);
        Ok(HostResponse::Authorization(AuthorizationResult {
            approved: true,
            reason: None,
        }))
    }

    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "TinyBus interface methods must be async even when this fixture returns immediately"
    )]
    async fn authorize_x402_payment(
        &self,
        _request: tinywallet_bus::wire::AuthorizeX402PaymentRequest,
    ) -> tinybus::Result<tinywallet_bus::wire::HostResponse> {
        use tinywallet_bus::wire::{AuthorizationResult, HostResponse};
        Ok(HostResponse::Authorization(AuthorizationResult {
            approved: true,
            reason: None,
        }))
    }
}

pub(super) async fn callbacks() -> (
    HostCallbacks,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<
        std::sync::Mutex<Vec<tinywallet_bus::wire::AuthorizeNativeWalletExecutionRequest>>,
    >,
    std::sync::Arc<std::sync::Mutex<Vec<ChainTransportRequest>>>,
    tinybus::Connection,
    tokio::task::JoinHandle<tinybus::Result<()>>,
) {
    use std::sync::atomic::AtomicBool;

    let bus = tinybus::transport::memory::MemoryBus::new();
    let broker = tinybus::broker::Broker::new();
    let task = broker.spawn(bus.clone());
    let host = tinybus::Connection::connect(bus.connect().await.unwrap())
        .await
        .unwrap();
    let authorize = std::sync::Arc::new(AtomicBool::new(true));
    let native_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let transport_requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    host.serve_at(
        crate::service::HOST_OBJECT_PATH.try_into().unwrap(),
        TestHost {
            authorize: authorize.clone(),
            native_requests: native_requests.clone(),
            transport_requests: transport_requests.clone(),
        },
    )
    .await
    .unwrap();
    host.request_name(crate::service::HOST_INTERFACE)
        .await
        .unwrap();
    let client = tinybus::Connection::connect(bus.connect().await.unwrap())
        .await
        .unwrap();
    assert!(
        client
            .list_names()
            .await
            .unwrap()
            .iter()
            .any(|name| name.as_str() == crate::service::HOST_INTERFACE)
    );
    (
        HostCallbacks::new(&client).unwrap(),
        authorize,
        native_requests,
        transport_requests,
        host,
        task,
    )
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "One in-memory fixture proves every adapter and typed approval mapping together"
)]
async fn host_adapters_and_quote_approval_cover_supported_operations() {
    use tinywallet_web3::crypto::defaults::EvmNetwork;
    use tinywallet_web3::crypto::service::{BridgeQuoteParams, DappCallParams, SwapQuoteParams};

    let (callbacks, _, _, _, _host, broker_task) = callbacks().await;
    let accounts = HostAccounts(callbacks.clone()).status().await.unwrap();
    assert!(accounts.configured);
    assert_eq!(accounts.accounts.len(), 4);
    let backend = HostWeb3Backend(callbacks.clone());
    assert_eq!(backend.routes().await.unwrap()["routes"][0], "evm");
    assert!(
        backend
            .swap_tx(&serde_json::json!({"amount":"1"}))
            .await
            .is_ok()
    );
    assert!(
        backend
            .bridge_tx(&serde_json::json!({"amount":"1"}))
            .await
            .is_ok()
    );

    let transport = HostTransport::new(callbacks.clone());
    let id = network(Chain::Evm, Some(1));
    assert_eq!(
        transport
            .json_rpc(id, "eth_chainId", Value::Null)
            .await
            .unwrap(),
        serde_json::json!("0x1")
    );
    assert!(matches!(
        transport
            .json_rpc(id, "fixture_unreachable", Value::Null)
            .await
            .unwrap_err(),
        TransportError::Unreachable { .. }
    ));
    assert!(matches!(
        transport
            .json_rpc(id, "fixture_rpc_error", Value::Null)
            .await
            .unwrap_err(),
        TransportError::Rpc { .. }
    ));
    assert_eq!(
        transport.rest_get(id, "balance").await.unwrap(),
        "rest response"
    );
    assert_eq!(
        transport
            .rest_post(id, "send", "body".into(), "application/json")
            .await
            .unwrap(),
        "rest response"
    );

    let runtime = Web3Runtime::new(callbacks);
    let swap = runtime
        .service
        .quote_swap(SwapQuoteParams {
            chain_id: 1,
            token_in: "0x0000000000000000000000000000000000000000".to_string(),
            token_in_amount: "1".to_string(),
            token_out: "0x0000000000000000000000000000000000000001".to_string(),
            token_out_recipient: None,
            sender_address: None,
            slippage: None,
        })
        .await
        .unwrap();
    assert_eq!(
        runtime
            .execution_approval(&swap.quote_id, None)
            .unwrap()
            .operation,
        "swap"
    );

    let bridge = runtime
        .service
        .quote_bridge(BridgeQuoteParams {
            src_chain_id: 1,
            src_chain_token_in: "0x0".to_string(),
            src_chain_token_in_amount: "1".to_string(),
            dst_chain_id: 10,
            dst_chain_token_out: "0x1".to_string(),
            dst_chain_token_out_amount: None,
            dst_chain_token_out_recipient: None,
            src_chain_order_authority_address: None,
            dst_chain_order_authority_address: None,
        })
        .await
        .unwrap();
    assert_eq!(
        runtime
            .execution_approval(&bridge.quote_id, None)
            .unwrap()
            .operation,
        "bridge"
    );

    let solana_bridge = runtime
        .service
        .quote_bridge(BridgeQuoteParams {
            src_chain_id: tinywallet_web3::crypto::service::DEBRIDGE_SOLANA_CHAIN_ID,
            src_chain_token_in: "So11111111111111111111111111111111111111112".to_string(),
            src_chain_token_in_amount: "1".to_string(),
            dst_chain_id: 1,
            dst_chain_token_out: "0x1".to_string(),
            dst_chain_token_out_amount: None,
            dst_chain_token_out_recipient: None,
            src_chain_order_authority_address: None,
            dst_chain_order_authority_address: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        runtime
            .execution_approval(&solana_bridge.quote_id, None)
            .unwrap()
            .solana_intent,
        Some(Web3ExecutionIntent::Solana { tx_blob_hex }) if tx_blob_hex == "deadbeef"
    ));

    let dapp = runtime
        .service
        .prepare_dapp_call(DappCallParams {
            contract_address: "0x1111111111111111111111111111111111111111".to_string(),
            calldata: "0xabcd".to_string(),
            value_raw: Some("0".to_string()),
            evm_network: Some(EvmNetwork::EthereumMainnet),
        })
        .await
        .unwrap();
    assert_eq!(
        runtime
            .execution_approval(&dapp.quote_id, None)
            .unwrap()
            .operation,
        "dapp_call"
    );
    broker_task.abort();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one MemoryBus scenario covers the Web3 service lifecycle across success and faults"
)]
async fn wallet_web3_handlers_cover_configured_quote_and_close_lifecycle() {
    use tinywallet_bus::wire::{
        EvmNetwork, RpcEndpointKey, SolanaCluster, Web3CloseRequest, Web3ConfigureRequest,
        Web3ExecuteRequest, Web3QuoteRequest,
    };

    let (callbacks, _authorize, _, transport_requests, _host, broker_task) = callbacks().await;
    let wallet = crate::service::Wallet {
        callbacks: Some(callbacks),
        ..crate::service::Wallet::default()
    };

    let configured = wallet
        .web3_configure_with_endpoints(Web3ConfigureRequest {
            solana_cluster: SolanaCluster::Mainnet,
            overridden_endpoints: vec![RpcEndpointKey::Evm {
                network: EvmNetwork::EthereumMainnet,
            }],
        })
        .await
        .unwrap();
    let handle = configured.service;
    let routes = wallet.web3_routes(()).await.unwrap();
    assert_eq!(routes["routes"][0], "evm");
    let owner = tinywallet_bus::wire::QuoteOwner {
        thread_id: "wallet-lifecycle-thread".to_string(),
        client_id: "wallet-lifecycle-client".to_string(),
    };

    let swap = wallet
        .web3_swap_quote(Web3QuoteRequest {
            service: handle.clone(),
            owner: Some(owner.clone()),
            params: serde_json::json!({
                "chainId": 1,
                "tokenIn": "0x0000000000000000000000000000000000000000",
                "tokenInAmount": "1",
                "tokenOut": "0x0000000000000000000000000000000000000001"
            }),
        })
        .await
        .unwrap();
    assert_ne!(swap.quote_id, "");
    assert_eq!(
        swap.signing_chain,
        tinywallet_bus::wire::WalletChain::Evm,
        "the module reports the chain from its stored unsigned transaction"
    );
    assert_eq!(
        serde_json::to_value(&swap).unwrap()["signingChain"],
        "evm",
        "the wire response carries the authoritative chain without changing quote summary data"
    );

    let solana_bridge = wallet
        .web3_bridge_quote(Web3QuoteRequest {
            service: handle.clone(),
            owner: Some(tinywallet_bus::wire::QuoteOwner {
                thread_id: "solana-thread".to_string(),
                client_id: "solana-client".to_string(),
            }),
            params: serde_json::json!({
                "srcChainId": 7_565_164,
                "srcChainTokenIn": "So11111111111111111111111111111111111111112",
                "srcChainTokenInAmount": "1",
                "dstChainId": 1,
                "dstChainTokenOut": "0x0000000000000000000000000000000000000001"
            }),
        })
        .await
        .unwrap();
    assert_eq!(
        solana_bridge.signing_chain,
        tinywallet_bus::wire::WalletChain::Solana,
        "the module reports the chain from its stored Solana transaction"
    );
    assert_eq!(
        serde_json::to_value(&solana_bridge).unwrap()["signingChain"],
        "solana"
    );

    let execution = wallet
        .web3_execute(Web3ExecuteRequest {
            service: handle.clone(),
            owner: Some(owner),
            quote_id: swap.quote_id.clone(),
            evm_max_fee_wei: mainnet_fee_maximum(),
            confirmed: true,
            secret: SecretMaterial {
                mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
                chain: tinywallet_bus::Chain::Evm,
            },
        })
        .await
        .unwrap();
    assert_eq!(execution.quote_id, swap.quote_id);
    assert_eq!(execution.transaction_hash, "0xfeedface");
    let requests = transport_requests.lock().unwrap().clone();
    assert!(requests.iter().any(|request| match request {
        ChainTransportRequest::JsonRpc { network, .. }
        | ChainTransportRequest::RestGet { network, .. }
        | ChainTransportRequest::RestPost { network, .. } => {
            network.endpoint_ref.as_deref().is_some_and(|reference| {
                configured
                    .endpoint_references
                    .iter()
                    .any(|endpoint| endpoint.reference == reference)
            })
        }
    }));
    assert!(configured.endpoint_references.iter().all(|endpoint| {
        serde_json::to_value(endpoint)
            .expect("endpoint references serialize")
            .get("url")
            .is_none()
    }));
    for result in [
        wallet
            .web3_bridge_quote(Web3QuoteRequest {
                service: handle.clone(),
                owner: None,
                params: serde_json::json!({
                    "srcChainId": 1,
                    "srcChainTokenIn": "0x0",
                    "srcChainTokenInAmount": "1",
                    "dstChainId": 10,
                    "dstChainTokenOut": "0x1"
                }),
            })
            .await,
        wallet
            .web3_dapp_quote(Web3QuoteRequest {
                service: handle.clone(),
                owner: None,
                params: serde_json::json!({
                    "contractAddress": "0x1111111111111111111111111111111111111111",
                    "calldata": "0xabcd",
                    "valueRaw": "0",
                    "evmNetwork": "ethereum_mainnet"
                }),
            })
            .await,
    ] {
        assert!(result.is_ok());
    }

    let bad_params = wallet
        .web3_swap_quote(Web3QuoteRequest {
            service: handle.clone(),
            owner: None,
            params: serde_json::json!({"unknown": true}),
        })
        .await
        .unwrap_err();
    assert!(bad_params.to_string().contains("InvalidInput"));

    let wrong_handle = tinywallet_bus::wire::Web3ServiceHandle {
        handle: "stale-web3-service".to_string(),
    };
    let stale = wallet
        .web3_close(Web3CloseRequest {
            service: wrong_handle.clone(),
        })
        .await
        .unwrap_err();
    assert!(stale.to_string().contains("Web3OperationFailed"));

    let unconfirmed = wallet
        .web3_execute(Web3ExecuteRequest {
            service: handle.clone(),
            owner: None,
            quote_id: swap.quote_id.clone(),
            evm_max_fee_wei: std::collections::BTreeMap::new(),
            confirmed: false,
            secret: SecretMaterial {
                mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
                chain: tinywallet_bus::Chain::Evm,
            },
        })
        .await
        .unwrap_err();
    assert!(unconfirmed.to_string().contains("InvalidInput"));

    let missing_quote = wallet
        .web3_execute(Web3ExecuteRequest {
            service: handle.clone(),
            owner: None,
            quote_id: "missing-quote".to_string(),
            evm_max_fee_wei: std::collections::BTreeMap::new(),
            confirmed: true,
            secret: SecretMaterial {
                mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
                chain: tinywallet_bus::Chain::Evm,
            },
        })
        .await
        .unwrap_err();
    assert!(missing_quote.to_string().contains("Web3OperationFailed"));

    wallet
        .web3_close(Web3CloseRequest {
            service: handle.clone(),
        })
        .await
        .unwrap();
    assert!(wallet.web3_routes(()).await.is_err());
    assert!(
        wallet
            .web3_close(Web3CloseRequest { service: handle })
            .await
            .is_err()
    );
    broker_task.abort();
}

fn mainnet_fee_maximum() -> std::collections::BTreeMap<EvmNetwork, String> {
    [(EvmNetwork::EthereumMainnet, "21000".to_string())].into()
}

#[tokio::test]
async fn module_signer_refuses_an_evm_fee_outside_the_host_maximum() {
    use tinywallet_bus::wire::{SecretMaterial, TransactionSpec};
    use tinywallet_web3::crypto::seams::WalletSigner;
    use tinywallet_web3::crypto::wallet::WalletChain;

    let (callbacks, authorize, _, _, _host, broker_task) = callbacks().await;
    authorize.store(false, std::sync::atomic::Ordering::SeqCst);
    let signer = ModuleSigner(callbacks);
    let secret = SecretMaterial {
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
        derivation_path: "m/44'/60'/0'/0/0".to_string(),
        chain: tinywallet_bus::Chain::Evm,
    };
    let approval = Web3ApprovalContext {
        quote_id: "quote".to_string(),
        operation: "swap".to_string(),
        solana_intent: None,
    };
    let transaction = TransactionSpec::Evm {
        to: "0x3535353535353535353535353535353535353535".to_string(),
        value_wei: "1".to_string(),
        data_hex: "0x".to_string(),
        nonce: 0,
        gas_limit: 21_000,
        gas_price_wei: "2".to_string(),
        chain_id: 1,
    };
    for (maximums, expected) in [
        (mainnet_fee_maximum(), "above the 21000 wei maximum"),
        (
            std::collections::BTreeMap::new(),
            "no EVM fee maximum for ethereum_mainnet",
        ),
        (
            [(EvmNetwork::BaseMainnet, "1000000".to_string())].into(),
            "no EVM fee maximum for ethereum_mainnet",
        ),
        (
            [(EvmNetwork::EthereumMainnet, "lots".to_string())].into(),
            "is not a decimal wei amount",
        ),
    ] {
        let error = with_execution_context(
            None,
            secret.clone(),
            maximums,
            Some(approval.clone()),
            async {
                signer
                    .sign_transaction(WalletChain::Evm, &transaction)
                    .await
                    .unwrap_err()
            },
        )
        .await;
        assert!(error.contains(expected), "{error}");
    }
    broker_task.abort();
}

#[tokio::test]
async fn module_signer_checks_approval_and_secret_chain_before_signing() {
    use tinywallet_bus::wire::{Scheme, SecretMaterial, TransactionSpec};
    use tinywallet_web3::crypto::seams::WalletSigner;
    use tinywallet_web3::crypto::wallet::WalletChain;

    let (callbacks, authorize, _, _, _host, broker_task) = callbacks().await;
    let signer = ModuleSigner(callbacks);
    let secret = SecretMaterial {
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
        derivation_path: "m/44'/60'/0'/0/0".to_string(),
        chain: tinywallet_bus::Chain::Evm,
    };
    let approval = Web3ApprovalContext {
        quote_id: "quote".to_string(),
        operation: "swap".to_string(),
        solana_intent: None,
    };
    let transaction = TransactionSpec::Evm {
        to: "0x3535353535353535353535353535353535353535".to_string(),
        value_wei: "1".to_string(),
        data_hex: "0x".to_string(),
        nonce: 0,
        gas_limit: 21_000,
        gas_price_wei: "1".to_string(),
        chain_id: 1,
    };
    let (signed_tx, denied) = with_execution_context(
        None,
        secret.clone(),
        mainnet_fee_maximum(),
        Some(approval.clone()),
        async {
            let message_signature = signer
                .sign_transaction(WalletChain::Evm, &transaction)
                .await
                .unwrap();
            authorize.store(false, std::sync::atomic::Ordering::SeqCst);
            let denied = signer
                .sign_transaction(WalletChain::Evm, &transaction)
                .await
                .unwrap_err();
            (message_signature, denied)
        },
    )
    .await;
    assert!(signed_tx.raw.starts_with("0x"));
    assert!(denied.contains("fixture decision"));
    let missing_approval =
        with_execution_context(None, secret.clone(), mainnet_fee_maximum(), None, async {
            signer
                .sign_transaction(WalletChain::Evm, &transaction)
                .await
                .unwrap_err()
        })
        .await;
    assert!(missing_approval.contains("approval context is unavailable"));
    let mismatch =
        with_execution_context(None, secret.clone(), mainnet_fee_maximum(), None, async {
            signer
                .sign_transaction(WalletChain::Solana, &transaction)
                .await
                .unwrap_err()
        })
        .await;
    assert!(mismatch.contains("does not match"));

    let account =
        with_execution_context(None, secret.clone(), mainnet_fee_maximum(), None, async {
            signer.derive_account(WalletChain::Evm).await.unwrap()
        })
        .await;
    assert!(account.address.starts_with("0x"));
    let message = with_execution_context(
        None,
        secret,
        std::collections::BTreeMap::new(),
        None,
        async {
            signer
                .sign_message(WalletChain::Evm, &[0x42; 32], Scheme::Secp256k1Prehash)
                .await
                .unwrap()
        },
    )
    .await;
    assert!(matches!(
        message,
        tinywallet_bus::wire::Signature::Secp256k1 { .. }
    ));
    broker_task.abort();
}
