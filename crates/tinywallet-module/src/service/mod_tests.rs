//! Tests for the wallet service boundary.
//!
//! These drive `build_unsigned` and `attach_signature` directly rather than
//! over a bus. What they are checking is the translation layer — wire types in,
//! `tinywallet` calls out, wire types back — and a broker in between would only
//! add a runtime to every case. The real loader round trip lives in
//! `tests/module_e2e.rs`.
//!
//! The load-bearing test is [`the_split_path_reproduces_a_one_shot_signature`]:
//! whatever this module returns must equal what the library produces signing in
//! one step, or moving signing out of the host has quietly changed what gets
//! broadcast.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tinywallet::wire::{
    AttachRequest, PublicKey, Scheme, Signature, SigningRequest, TransactionSpec, Utxo,
};
use tinywallet::{Chain, tx};

use super::{attach_signature, build_unsigned, hex};

/// The BIP-39 test vector mnemonic. Never use it for real funds.
const VECTOR: &str = "abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon abandon abandon about";

fn evm_key() -> Vec<u8> {
    tinywallet::key::derive(Chain::Evm, VECTOR, "m/44'/60'/0'/0/0")
        .unwrap()
        .secret_bytes()
        .to_vec()
}

/// The compressed SEC1 public key for a secret.
fn compressed_public(secret: &[u8]) -> String {
    use bitcoin::secp256k1::{PublicKey as SecpPublic, Secp256k1, SecretKey};
    let secret = SecretKey::from_slice(secret).unwrap();
    hex(&SecpPublic::from_secret_key(&Secp256k1::new(), &secret).serialize())
}

fn evm_spec() -> TransactionSpec {
    TransactionSpec::Evm {
        to: "0x3535353535353535353535353535353535353535".to_string(),
        value_wei: "1000000000000000000".to_string(),
        data_hex: "0x".to_string(),
        nonce: 9,
        gas_limit: 21_000,
        gas_price_wei: "20000000000".to_string(),
        chain_id: 1,
    }
}

/// Sign a prehashed digest the way a host would.
fn host_sign(digest_hex: &str, key: &[u8]) -> Signature {
    use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
    let mut digest = [0u8; 32];
    for (index, slot) in digest.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&digest_hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    let secret = SecretKey::from_slice(key).unwrap();
    let recoverable =
        Secp256k1::signing_only().sign_ecdsa_recoverable(&Message::from_digest(digest), &secret);
    let (recovery_id, compact) = recoverable.serialize_compact();
    Signature::Secp256k1 {
        rs_hex: hex(&compact),
        recovery_id: u8::try_from(recovery_id.to_i32()).unwrap(),
    }
}

#[test]
fn the_split_path_reproduces_a_one_shot_signature() {
    // The whole justification for the module: signing through it must produce
    // exactly what signing in-process produces.
    let key = evm_key();
    let spec = evm_spec();

    let unsigned = build_unsigned(&SigningRequest {
        transaction: spec.clone(),
        public_key: PublicKey {
            key_hex: compressed_public(&key),
        },
    })
    .unwrap();
    assert_eq!(unsigned.payloads.len(), 1);
    assert_eq!(unsigned.payloads[0].scheme, Scheme::Secp256k1Prehash);

    let signature = host_sign(&unsigned.payloads[0].bytes_hex, &key);
    let signed = attach_signature(&AttachRequest {
        transaction: spec,
        public_key: PublicKey {
            key_hex: compressed_public(&key),
        },
        signatures: vec![signature],
    })
    .unwrap();

    let expected = tx::evm::LegacyTransaction {
        nonce: 9,
        gas_price: 20_000_000_000,
        gas_limit: 21_000,
        to: Some("0x3535353535353535353535353535353535353535".to_string()),
        value: 1_000_000_000_000_000_000,
        data: Vec::new(),
        chain_id: 1,
    }
    .sign(&key)
    .unwrap();

    assert_eq!(signed.raw, format!("0x{}", hex(&expected)));
    assert_eq!(
        signed.txid,
        Some(tx::evm::LegacyTransaction::hash_of(&expected))
    );
}

#[test]
fn a_bitcoin_request_returns_one_payload_per_selected_input() {
    // Bitcoin is the only chain needing more than one signature, and the
    // count and order are the contract the host signs against.
    let key = tinywallet::key::derive(Chain::Btc, VECTOR, "m/84'/0'/0'/0/0").unwrap();
    let spec = TransactionSpec::Btc {
        from: key.address().to_string(),
        to: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
        amount_sat: 150_000,
        fee_sat: 2_000,
        utxos: vec![
            Utxo {
                txid: "7f3b662ea8b6ff2e0e1a1f9bd0f1c39a6b8ba51e1b0f0e0d0c0b0a0908070605"
                    .to_string(),
                vout: 0,
                value: 60_000,
            },
            Utxo {
                txid: "7f3b662ea8b6ff2e0e1a1f9bd0f1c39a6b8ba51e1b0f0e0d0c0b0a0908070605"
                    .to_string(),
                vout: 1,
                value: 70_000,
            },
            Utxo {
                txid: "7f3b662ea8b6ff2e0e1a1f9bd0f1c39a6b8ba51e1b0f0e0d0c0b0a0908070605"
                    .to_string(),
                vout: 2,
                value: 80_000,
            },
        ],
    };

    let unsigned = build_unsigned(&SigningRequest {
        transaction: spec,
        public_key: PublicKey {
            key_hex: compressed_public(key.secret_bytes()),
        },
    })
    .unwrap();

    assert!(
        unsigned.payloads.len() > 1,
        "the fixture must select several inputs"
    );
    for payload in &unsigned.payloads {
        assert_eq!(payload.scheme, Scheme::Secp256k1Prehash);
        assert_eq!(payload.bytes_hex.len(), 64, "a sighash is 32 bytes");
    }
}

#[test]
fn a_solana_payload_is_the_message_not_a_digest() {
    // ed25519 hashes internally. A host that pre-hashes produces a signature
    // the network rejects, so the scheme tag has to say so.
    let key = tinywallet::key::derive(Chain::Solana, VECTOR, "m/44'/501'/0'/0'").unwrap();
    let unsigned = build_unsigned(&SigningRequest {
        transaction: TransactionSpec::Solana {
            from: key.address().to_string(),
            to: "11111111111111111111111111111111".to_string(),
            lamports: 1_000_000_000,
            recent_blockhash: "11111111111111111111111111111111".to_string(),
        },
        public_key: PublicKey {
            key_hex: hex(key.secret_bytes()),
        },
    })
    .unwrap();

    assert_eq!(unsigned.payloads[0].scheme, Scheme::Ed25519);
    assert!(
        unsigned.payloads[0].bytes_hex.len() > 64,
        "the payload is the whole message, not a 32-byte digest"
    );
}

#[test]
fn the_chain_comes_from_the_transaction_rather_than_a_separate_field() {
    // This replaces a test that fed a request whose `chain` tag contradicted
    // its transaction. That state is no longer expressible: the requests carry
    // no `chain`, so `TransactionSpec` is the single source of truth and the
    // disagreement cannot be constructed. What is worth pinning instead is
    // that the mapping is right for every variant.
    use tinywallet::wire::Utxo;

    let cases = [
        (
            TransactionSpec::Btc {
                from: String::new(),
                to: String::new(),
                amount_sat: 0,
                fee_sat: 0,
                utxos: Vec::<Utxo>::new(),
            },
            Chain::Btc,
        ),
        (evm_spec(), Chain::Evm),
        (
            TransactionSpec::Solana {
                from: String::new(),
                to: String::new(),
                lamports: 0,
                recent_blockhash: String::new(),
            },
            Chain::Solana,
        ),
        (
            TransactionSpec::Tron {
                raw_data_hex: String::new(),
                expected_to: String::new(),
                expected_txid: String::new(),
                transfer: tinywallet::wire::TronTransfer::Native { amount_sun: 0 },
            },
            Chain::Tron,
        ),
    ];

    for (spec, expected) in cases {
        assert_eq!(spec.chain(), expected);
    }
}

#[test]
fn an_ed25519_signature_is_refused_for_a_secp256k1_chain() {
    let error = attach_signature(&AttachRequest {
        transaction: evm_spec(),
        public_key: PublicKey {
            key_hex: compressed_public(&evm_key()),
        },
        signatures: vec![Signature::Ed25519 {
            signature_hex: "ab".repeat(64),
        }],
    })
    .unwrap_err();

    let rendered = format!("{error:?}");
    assert!(rendered.contains("InvalidInput"), "{rendered}");
}

#[test]
fn a_wrong_signature_count_is_refused_rather_than_truncated() {
    let error = attach_signature(&AttachRequest {
        transaction: evm_spec(),
        public_key: PublicKey {
            key_hex: compressed_public(&evm_key()),
        },
        signatures: vec![],
    })
    .unwrap_err();

    let rendered = format!("{error:?}");
    assert!(rendered.contains("InvalidInput"), "{rendered}");
}

#[test]
fn a_tron_transaction_whose_txid_does_not_match_its_bytes_is_refused() {
    // The defence against a compromised node: it must not be possible to get a
    // signature over bytes whose recomputed id disagrees with what was claimed.
    let error = build_unsigned(&SigningRequest {
        transaction: TransactionSpec::Tron {
            raw_data_hex: "0a02b1f12208".to_string() + &"ab".repeat(64),
            expected_to: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t".to_string(),
            expected_txid: "00".repeat(32),
            transfer: tinywallet::wire::TronTransfer::Native { amount_sun: 0 },
        },
        public_key: PublicKey {
            key_hex: compressed_public(&evm_key()),
        },
    })
    .unwrap_err();

    let rendered = format!("{error:?}");
    assert!(rendered.contains("InvalidInput"), "{rendered}");
}

#[test]
fn a_tron_transaction_paying_a_decoy_recipient_is_refused_on_the_signing_side() {
    // The case that motivated moving this module off `verify_transfer`: the
    // requested address IS present in `raw_data`, but as an unrelated trailing
    // field, while `to_address` pays someone else. A byte-run search over the
    // hex is satisfied by the decoy and would have signed it.
    //
    // The host checks this too, but the check that matters is the one on the
    // side holding the key — a host is exactly what a caller could be lying to.
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                return out;
            }
        }
    }
    fn tagged(number: u64, wire: u64) -> Vec<u8> {
        varint((number << 3) | wire)
    }
    fn bytes_field(number: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = tagged(number, 2);
        out.extend(varint(payload.len() as u64));
        out.extend(payload);
        out
    }
    fn addr(a: &str) -> Vec<u8> {
        let h = tinywallet::address::tron::to_hex(a).unwrap();
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    const REQUESTED: &str = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
    const ATTACKER: &str = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH";

    // TransferContract paying the attacker, for the requested amount.
    let mut payload = bytes_field(2, &addr(ATTACKER));
    payload.extend({
        let mut f = tagged(3, 0);
        f.extend(varint(1_000_000));
        f
    });
    let mut any = bytes_field(1, b"type.googleapis.com/protocol.TransferContract");
    any.extend(bytes_field(2, &payload));
    let mut contract = {
        let mut f = tagged(1, 0);
        f.extend(varint(1));
        f
    };
    contract.extend(bytes_field(2, &any));
    let mut raw = bytes_field(11, &contract);
    // The decoy: the requested recipient, somewhere harmless.
    raw.extend(bytes_field(99, &addr(REQUESTED)));

    let raw_data_hex = hex(&raw);
    let expected_txid = tx::tron::recompute_txid(&raw_data_hex).unwrap();
    let transfer = tinywallet::wire::TronTransfer::Native {
        amount_sun: 1_000_000,
    };

    // The old check would have passed this.
    assert!(
        tx::tron::verify_transfer(&raw_data_hex, REQUESTED, &expected_txid, &transfer).is_ok(),
        "precondition: the byte-run search is fooled by the decoy"
    );

    let error = build_unsigned(&SigningRequest {
        transaction: TransactionSpec::Tron {
            raw_data_hex,
            expected_to: REQUESTED.to_string(),
            expected_txid,
            transfer,
        },
        public_key: PublicKey {
            key_hex: compressed_public(&evm_key()),
        },
    })
    .unwrap_err();

    let rendered = format!("{error:?}");
    assert!(rendered.contains("InvalidInput"), "{rendered}");
    assert!(
        rendered.contains("does not pay the requested recipient"),
        "{rendered}"
    );
}

#[test]
fn the_exported_names_are_the_published_ones() {
    // A host resolves the module by these strings; changing either is a
    // breaking change that no type system catches.
    assert_eq!(super::BUS_NAME, "ai.tinyhumans.tinywallet.Wallet");
    assert_eq!(super::OBJECT_PATH, "/ai/tinyhumans/tinywallet/Wallet");
}

#[test]
fn base64_matches_its_specification_for_every_padding_case() {
    // Hand-rolled, so the three chunk remainders each need a vector.
    assert_eq!(super::base64(b""), "");
    assert_eq!(super::base64(b"f"), "Zg==");
    assert_eq!(super::base64(b"fo"), "Zm8=");
    assert_eq!(super::base64(b"foo"), "Zm9v");
    assert_eq!(super::base64(b"foob"), "Zm9vYg==");
    assert_eq!(super::base64(b"fooba"), "Zm9vYmE=");
    assert_eq!(super::base64(b"foobar"), "Zm9vYmFy");
}

// ---------------------------------------------------------------------------
// The confidential flow
// ---------------------------------------------------------------------------

use tinywallet::wire::{ExportRequest, SecretMaterial, SignMessageRequest, SignRequest};

use super::{derive_account, export_key, sign_message, sign_transaction};

fn secret(chain: Chain, path: &str) -> SecretMaterial {
    SecretMaterial {
        mnemonic: VECTOR.to_string(),
        derivation_path: path.to_string(),
        chain,
    }
}

#[test]
fn the_one_shot_path_agrees_with_the_split_path_byte_for_byte() {
    // The load-bearing test for this flow, and the counterpart to
    // `the_split_path_reproduces_a_one_shot_signature`. Moving the key into
    // this module must not change a single byte of what gets broadcast; if it
    // does, funds move differently than the host's own tests believe.
    let spec = evm_spec();
    let key = evm_key();

    // Split: host derives, module builds, host signs, module assembles.
    let public_key = PublicKey {
        key_hex: compressed_public(&key),
    };
    let unsigned = build_unsigned(&SigningRequest {
        transaction: spec.clone(),
        public_key: public_key.clone(),
    })
    .unwrap();
    let split = attach_signature(&AttachRequest {
        transaction: spec.clone(),
        public_key,
        signatures: unsigned
            .payloads
            .iter()
            .map(|payload| host_sign(&payload.bytes_hex, &key))
            .collect(),
    })
    .unwrap();

    // One-shot: the module does all of it from the phrase alone.
    let one_shot = sign_transaction(&SignRequest {
        secret: secret(Chain::Evm, "m/44'/60'/0'/0/0"),
        transaction: spec,
    })
    .unwrap();

    assert_eq!(one_shot, split);
}

#[test]
fn a_solana_transfer_signs_the_same_way_through_both_paths() {
    // Solana is the ed25519 arm, and the only chain whose payload is the
    // message rather than a digest — so the secp256k1 case passing says
    // nothing about it.
    let spec = TransactionSpec::Solana {
        from: tinywallet::key::derive(Chain::Solana, VECTOR, "m/44'/501'/0'/0'")
            .unwrap()
            .address()
            .to_string(),
        to: "11111111111111111111111111111113".to_string(),
        lamports: 1_000,
        recent_blockhash: "11111111111111111111111111111114".to_string(),
    };

    let derived = tinywallet::key::derive(Chain::Solana, VECTOR, "m/44'/501'/0'/0'").unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(
        &<[u8; 32]>::try_from(derived.secret_bytes()).unwrap(),
    );
    let public_key = PublicKey {
        key_hex: hex(&signing.verifying_key().to_bytes()),
    };
    let unsigned = build_unsigned(&SigningRequest {
        transaction: spec.clone(),
        public_key: public_key.clone(),
    })
    .unwrap();
    let signatures = unsigned
        .payloads
        .iter()
        .map(|payload| {
            use ed25519_dalek::Signer;
            let bytes = super::decode_hex(&payload.bytes_hex).unwrap();
            Signature::Ed25519 {
                signature_hex: hex(&signing.sign(&bytes).to_bytes()),
            }
        })
        .collect();
    let split = attach_signature(&AttachRequest {
        transaction: spec.clone(),
        public_key,
        signatures,
    })
    .unwrap();

    let one_shot = sign_transaction(&SignRequest {
        secret: secret(Chain::Solana, "m/44'/501'/0'/0'"),
        transaction: spec,
    })
    .unwrap();

    assert_eq!(one_shot, split);
}

#[test]
fn a_derivation_chain_that_disagrees_with_the_transaction_is_refused() {
    // Without this check a Solana phrase walked with EVM rules would sign a
    // real EVM transaction from an address the user has never seen. The
    // request is internally plausible, so nothing downstream would object.
    let error = sign_transaction(&SignRequest {
        secret: secret(Chain::Solana, "m/44'/501'/0'/0'"),
        transaction: evm_spec(),
    })
    .unwrap_err();

    match error {
        super::Failure::InvalidInput(message) => {
            assert!(message.contains("chain"), "{message}");
        }
        super::Failure::BuildFailed(message) => {
            panic!("expected InvalidInput, got BuildFailed({message})")
        }
    }

    // And the matching pair is accepted, so the test cannot pass by refusing
    // everything.
    assert!(
        sign_transaction(&SignRequest {
            secret: secret(Chain::Evm, "m/44'/60'/0'/0/0"),
            transaction: evm_spec(),
        })
        .is_ok()
    );
}

#[test]
fn deriving_an_account_reports_the_published_vector_address_and_no_key() {
    // Pinned against the BIP-39 vector rather than against another call into
    // the same derivation code, which would agree with itself however wrong it
    // was.
    let account = derive_account(&secret(Chain::Evm, "m/44'/60'/0'/0/0")).unwrap();
    assert_eq!(
        account.address,
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );

    // A compressed SEC1 public key, and emphatically not the secret: 33 bytes
    // starting 02 or 03, and different from the 32-byte private key.
    assert_eq!(account.public_key.key_hex.len(), 66);
    assert!(
        account.public_key.key_hex.starts_with("02")
            || account.public_key.key_hex.starts_with("03")
    );
    assert_ne!(account.public_key.key_hex, hex(&evm_key()));
}

#[test]
fn an_exported_key_is_the_derived_key_for_the_address_it_names() {
    let exported = export_key(&ExportRequest {
        secret: secret(Chain::Evm, "m/44'/60'/0'/0/0"),
    })
    .unwrap();
    assert_eq!(exported.secret_key_hex, hex(&evm_key()));
    assert_eq!(
        exported.address,
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );
}

#[test]
fn neither_a_phrase_nor_an_exported_key_survives_being_formatted() {
    // A derived `Debug` would put a live recovery phrase into every log line
    // and panic message that ever formatted a request. That is the leak this
    // whole arrangement exists to prevent, arriving through the back door — so
    // it is asserted rather than left to review.
    let material = secret(Chain::Evm, "m/44'/60'/0'/0/0");
    let rendered = format!("{material:?}");
    assert!(!rendered.contains("abandon"), "{rendered}");
    assert!(rendered.contains("<redacted>"), "{rendered}");
    // The non-secret fields stay legible, or the redaction has cost the
    // diagnostics it was meant to preserve.
    assert!(rendered.contains("m/44'/60'/0'/0/0"), "{rendered}");

    let exported = export_key(&ExportRequest { secret: material }).unwrap();
    let rendered = format!("{exported:?}");
    assert!(!rendered.contains(&exported.secret_key_hex), "{rendered}");
    assert!(rendered.contains("<redacted>"), "{rendered}");
}

#[test]
fn a_rejected_phrase_is_not_quoted_back_in_the_error() {
    // An error that echoed the phrase would write it wherever the error went,
    // undoing the confidential delivery that carried it here.
    let error = sign_transaction(&SignRequest {
        secret: SecretMaterial {
            mnemonic: "clearly not a valid bip39 phrase at all".to_string(),
            derivation_path: "m/44'/60'/0'/0/0".to_string(),
            chain: Chain::Evm,
        },
        transaction: evm_spec(),
    })
    .unwrap_err();

    let rendered = format!("{error:?}");
    assert!(!rendered.contains("clearly not a valid"), "{rendered}");
}

#[test]
fn a_signed_message_verifies_against_the_derived_public_key() {
    // Pinned against ed25519 verification rather than against another call into
    // the same signing code, which would agree with itself however wrong it was.
    use ed25519_dalek::{Signature as DalekSignature, Verifier, VerifyingKey};

    let message = b"solana message bytes the module cannot interpret";
    let signature = sign_message(&SignMessageRequest {
        secret: secret(Chain::Solana, "m/44'/501'/0'/0'"),
        message_hex: hex(message),
        scheme: Scheme::Ed25519,
    })
    .unwrap();

    let Signature::Ed25519 { signature_hex } = signature else {
        panic!("an ed25519 request must produce an ed25519 signature");
    };

    let account = derive_account(&secret(Chain::Solana, "m/44'/501'/0'/0'")).unwrap();
    let verifying = VerifyingKey::from_bytes(
        &<[u8; 32]>::try_from(super::decode_hex(&account.public_key.key_hex).unwrap()).unwrap(),
    )
    .unwrap();
    let bytes: [u8; 64] = super::decode_hex(&signature_hex)
        .unwrap()
        .try_into()
        .unwrap();
    verifying
        .verify(message, &DalekSignature::from_bytes(&bytes))
        .expect("the signature must verify under the account's own public key");
}

#[test]
fn signing_a_message_honours_the_requested_scheme_rather_than_the_chain() {
    // The scheme is explicit precisely so it cannot be inferred wrongly. An EVM
    // key asked for a prehash signature must get one — and a 32-byte digest is
    // required, so a caller cannot hand over a whole message by mistake and
    // have it hashed into something it did not mean to sign.
    let digest = [7u8; 32];
    let signature = sign_message(&SignMessageRequest {
        secret: secret(Chain::Evm, "m/44'/60'/0'/0/0"),
        message_hex: hex(&digest),
        scheme: Scheme::Secp256k1Prehash,
    })
    .unwrap();
    assert!(matches!(signature, Signature::Secp256k1 { .. }));

    let too_long = sign_message(&SignMessageRequest {
        secret: secret(Chain::Evm, "m/44'/60'/0'/0/0"),
        message_hex: hex(&[7u8; 33]),
        scheme: Scheme::Secp256k1Prehash,
    });
    assert!(
        too_long.is_err(),
        "a prehash request must refuse anything that is not a 32-byte digest"
    );
}

#[test]
fn a_message_signature_equals_what_the_transaction_path_produces() {
    // The two paths must not drift: `SignMessage` over the bytes the builder
    // emitted has to equal what `SignTransaction` puts in the transaction, or
    // the Solana callers that use it would broadcast a different signature than
    // the equivalent module-built transfer.
    let spec = TransactionSpec::Solana {
        from: tinywallet::key::derive(Chain::Solana, VECTOR, "m/44'/501'/0'/0'")
            .unwrap()
            .address()
            .to_string(),
        to: "11111111111111111111111111111113".to_string(),
        lamports: 7,
        recent_blockhash: "11111111111111111111111111111114".to_string(),
    };
    let account = derive_account(&secret(Chain::Solana, "m/44'/501'/0'/0'")).unwrap();
    let unsigned = build_unsigned(&SigningRequest {
        transaction: spec,
        public_key: account.public_key.clone(),
    })
    .unwrap();
    let payload = &unsigned.payloads[0];

    let direct = sign_message(&SignMessageRequest {
        secret: secret(Chain::Solana, "m/44'/501'/0'/0'"),
        message_hex: payload.bytes_hex.clone(),
        scheme: payload.scheme,
    })
    .unwrap();

    let via_payload = super::sign_payload(
        payload,
        tinywallet::key::derive(Chain::Solana, VECTOR, "m/44'/501'/0'/0'")
            .unwrap()
            .secret_bytes(),
    )
    .unwrap();
    assert_eq!(direct, via_payload);
}

#[tokio::test]
async fn module_validation_preserves_trimmed_addresses_and_bitcoin_sender_rules() {
    use tinywallet_bus::wire::ValidateAddressRequest;
    let wallet = super::Wallet::default();
    let response = wallet
        .validate_address(ValidateAddressRequest {
            chain: Chain::Evm,
            address: " 0x3535353535353535353535353535353535353535 ".into(),
            sender: false,
        })
        .await
        .unwrap();
    assert_eq!(
        response.result.unwrap(),
        "0x3535353535353535353535353535353535353535"
    );
    let response = wallet
        .validate_address(ValidateAddressRequest {
            chain: Chain::Btc,
            address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT".into(),
            sender: true,
        })
        .await
        .unwrap();
    assert!(matches!(
        response.result,
        Err(tinywallet_bus::Error::UnsupportedAddressType { .. })
    ));
}

#[tokio::test]
async fn service_entrypoints_preserve_split_signatures_and_confidential_results() {
    let wallet = super::Wallet::default();
    let material = secret(Chain::Evm, "m/44'/60'/0'/0/0");
    let account = wallet.derive_account(material.clone()).await.unwrap();
    let exported = wallet
        .export_key(ExportRequest {
            secret: material.clone(),
        })
        .await
        .unwrap();
    assert_eq!(account.address, exported.address);
    let spec = evm_spec();
    let unsigned = wallet
        .build_unsigned(SigningRequest {
            transaction: spec.clone(),
            public_key: account.public_key.clone(),
        })
        .await
        .unwrap();
    let signed = wallet
        .attach_signature(AttachRequest {
            transaction: spec.clone(),
            public_key: account.public_key,
            signatures: unsigned
                .payloads
                .iter()
                .map(|payload| host_sign(&payload.bytes_hex, &evm_key()))
                .collect(),
        })
        .await
        .unwrap();
    let one_shot = wallet
        .sign_transaction(SignRequest {
            secret: material.clone(),
            transaction: spec,
        })
        .await
        .unwrap();
    assert_eq!(signed, one_shot);
    let signature = wallet
        .sign_message(SignMessageRequest {
            secret: material,
            scheme: Scheme::Secp256k1Prehash,
            message_hex: unsigned.payloads[0].bytes_hex.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        signature,
        host_sign(&unsigned.payloads[0].bytes_hex, &evm_key())
    );
}

#[tokio::test]
async fn service_rejected_secret_material_never_echoes_the_phrase_or_path() {
    let wallet = super::Wallet::default();
    let invalid = SecretMaterial {
        chain: Chain::Evm,
        mnemonic: "private-invalid-phrase".into(),
        derivation_path: "private-path".into(),
    };
    let errors = [
        wallet.derive_account(invalid.clone()).await.unwrap_err(),
        wallet
            .export_key(ExportRequest {
                secret: invalid.clone(),
            })
            .await
            .unwrap_err(),
        wallet
            .sign_transaction(SignRequest {
                secret: invalid.clone(),
                transaction: evm_spec(),
            })
            .await
            .unwrap_err(),
        wallet
            .sign_message(SignMessageRequest {
                secret: invalid,
                scheme: Scheme::Secp256k1Prehash,
                message_hex: "00".repeat(32),
            })
            .await
            .unwrap_err(),
    ];
    for error in errors {
        assert!(!error.to_string().contains("private-invalid-phrase"));
        assert!(!error.to_string().contains("private-path"));
    }
    for (chain, path) in [(Chain::Evm, "invalid"), (Chain::Solana, "m/44'/501'/0'/0")] {
        assert!(wallet.derive_account(secret(chain, path)).await.is_err());
    }
}

#[tokio::test]
async fn service_refuses_malformed_transaction_fields_and_signature_bytes() {
    let wallet = super::Wallet::default();
    let public = PublicKey {
        key_hex: compressed_public(&evm_key()),
    };
    for (value, data) in [("invalid", ""), ("1", "0"), ("1", "gg")] {
        let mut transaction = evm_spec();
        if let TransactionSpec::Evm {
            value_wei,
            data_hex,
            ..
        } = &mut transaction
        {
            *value_wei = value.into();
            *data_hex = data.into();
        }
        assert!(
            wallet
                .build_unsigned(SigningRequest {
                    transaction,
                    public_key: public.clone()
                })
                .await
                .is_err()
        );
    }
    for rs in ["00".into(), "gg".repeat(64), "é".repeat(64)] {
        assert!(
            wallet
                .attach_signature(AttachRequest {
                    transaction: evm_spec(),
                    public_key: public.clone(),
                    signatures: vec![Signature::Secp256k1 {
                        rs_hex: rs,
                        recovery_id: 0
                    }]
                })
                .await
                .is_err()
        );
    }
    let solana = TransactionSpec::Solana {
        from: "11111111111111111111111111111111".into(),
        to: "11111111111111111111111111111111".into(),
        lamports: 1,
        recent_blockhash: "11111111111111111111111111111111".into(),
    };
    for signatures in [
        vec![],
        vec![Signature::Secp256k1 {
            rs_hex: "00".repeat(64),
            recovery_id: 0,
        }],
        vec![Signature::Ed25519 {
            signature_hex: "00".into(),
        }],
    ] {
        assert!(
            wallet
                .attach_signature(AttachRequest {
                    transaction: solana.clone(),
                    public_key: public.clone(),
                    signatures
                })
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn a_valid_tron_contract_survives_module_build_sign_and_attach() {
    fn field(tag: u8, bytes: &[u8]) -> Vec<u8> {
        let mut result = vec![tag, u8::try_from(bytes.len()).unwrap()];
        result.extend(bytes);
        result
    }
    let destination = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
    let to = super::decode_hex(&tinywallet::address::tron::to_hex(destination).unwrap()).unwrap();
    let mut payload = field(0x12, &to);
    payload.extend([0x18, 0xc0, 0x84, 0x3d]); // 1,000,000 sun.
    let mut any = field(0x0a, b"type.googleapis.com/protocol.TransferContract");
    any.extend(field(0x12, &payload));
    let mut contract = vec![0x08, 0x01];
    contract.extend(field(0x12, &any));
    let raw_data_hex = hex(&field(0x5a, &contract));
    let expected_txid = tx::tron::recompute_txid(&raw_data_hex).unwrap();
    let transaction = TransactionSpec::Tron {
        raw_data_hex,
        expected_to: destination.into(),
        expected_txid: expected_txid.clone(),
        transfer: tinywallet::wire::TronTransfer::Native {
            amount_sun: 1_000_000,
        },
    };
    let wallet = super::Wallet::default();
    let material = secret(Chain::Tron, "m/44'/195'/0'/0/0");
    let derived = tinywallet::key::derive(
        material.chain,
        &material.mnemonic,
        &material.derivation_path,
    )
    .unwrap();
    let public = PublicKey {
        key_hex: compressed_public(derived.secret_bytes()),
    };
    let unsigned = wallet
        .build_unsigned(SigningRequest {
            transaction: transaction.clone(),
            public_key: public.clone(),
        })
        .await
        .unwrap();
    let signed = wallet
        .attach_signature(AttachRequest {
            transaction: transaction.clone(),
            public_key: public,
            signatures: vec![host_sign(
                &unsigned.payloads[0].bytes_hex,
                derived.secret_bytes(),
            )],
        })
        .await
        .unwrap();
    assert_eq!(signed.txid, Some(expected_txid));
    assert_eq!(
        signed,
        wallet
            .sign_transaction(SignRequest {
                secret: material,
                transaction
            })
            .await
            .unwrap()
    );
}

#[test]
fn signing_primitives_reject_invalid_key_and_payload_lengths() {
    use super::{SigningPayload, ed25519_signing_key, public_key_hex, sign_payload};
    assert!(public_key_hex(Chain::Evm, &[0; 32]).is_err());
    assert!(public_key_hex(Chain::Solana, &[0; 31]).is_err());
    assert!(ed25519_signing_key(&[0; 33]).is_err());
    assert!(
        sign_payload(
            &SigningPayload {
                bytes_hex: "00".repeat(31),
                scheme: Scheme::Secp256k1Prehash
            },
            &evm_key()
        )
        .is_err()
    );
    assert!(
        sign_payload(
            &SigningPayload {
                bytes_hex: "00".repeat(32),
                scheme: Scheme::Secp256k1Prehash
            },
            &[0; 32]
        )
        .is_err()
    );
    assert!(
        sign_payload(
            &SigningPayload {
                bytes_hex: "00".repeat(32),
                scheme: Scheme::Ed25519
            },
            &[0; 31]
        )
        .is_err()
    );
}

#[test]
fn transaction_shape_and_key_guards_refuse_cross_chain_inputs() {
    use super::{
        Failure, compressed_public_key, decimal_u128, decode_hex, evm_transaction, failure_kind,
        recovery_of, solana_transfer, unknown_kind,
    };
    use tinywallet::key;
    assert!(matches!(
        solana_transfer(&evm_spec()),
        Err(Failure::InvalidInput(_))
    ));
    let solana = TransactionSpec::Solana {
        from: "11111111111111111111111111111111".into(),
        to: "11111111111111111111111111111111".into(),
        lamports: 1,
        recent_blockhash: "11111111111111111111111111111111".into(),
    };
    assert!(matches!(
        evm_transaction(&solana),
        Err(Failure::InvalidInput(_))
    ));
    assert!(matches!(
        compressed_public_key("00"),
        Err(Failure::InvalidInput(_))
    ));
    assert!(matches!(
        decimal_u128("-1", "amount"),
        Err(Failure::InvalidInput(_))
    ));
    assert!(matches!(decode_hex("éé"), Err(Failure::InvalidInput(_))));
    assert!(matches!(unknown_kind(), Failure::InvalidInput(_)));
    assert_eq!(
        failure_kind(&key::Error::ChainNotCompiled { chain: Chain::Evm }),
        "chain not compiled into this module"
    );
    assert_eq!(failure_kind(&key::Error::InvalidMnemonic), "unsupported");
    assert_eq!(
        recovery_of(&Signature::Ed25519 {
            signature_hex: "00".repeat(64)
        }),
        0
    );
    // A blank recipient would sign a contract creation: refused.
    for blank in ["", "  "] {
        let mut creation = evm_spec();
        if let TransactionSpec::Evm { to, .. } = &mut creation {
            *to = blank.to_string();
        }
        assert!(matches!(
            evm_transaction(&creation),
            Err(Failure::InvalidInput(_))
        ));
    }
}

#[tokio::test]
async fn setup_serves_typed_validation_over_the_real_in_memory_bus() -> tinybus::Result<()> {
    use tinybus::{Connection, broker::Broker, transport::memory::MemoryBus};
    use tinywallet_bus::wire::{ValidateAddressRequest, ValidateAddressResponse};
    let bus = MemoryBus::new();
    let task = Broker::new().spawn(bus.clone());
    let connection = Connection::connect(bus.connect().await?).await?;
    super::setup(connection.clone()).await?;
    let client = Connection::connect(bus.connect().await?).await?;
    let proxy = client.proxy(super::BUS_NAME, super::OBJECT_PATH, super::BUS_NAME)?;
    let response: ValidateAddressResponse = proxy
        .call(
            "ValidateAddress",
            (ValidateAddressRequest {
                chain: Chain::Evm,
                address: "invalid".into(),
                sender: false,
            },),
        )
        .await?;
    assert!(matches!(
        response.result,
        Err(tinywallet_bus::Error::InvalidAddress { .. })
    ));
    let response: ValidateAddressResponse = proxy
        .call(
            "ValidateAddress",
            (ValidateAddressRequest {
                chain: Chain::Btc,
                address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT".into(),
                sender: true,
            },),
        )
        .await?;
    assert!(matches!(
        response.result,
        Err(tinywallet_bus::Error::UnsupportedAddressType {
            chain: Chain::Btc,
            ..
        })
    ));
    task.abort();
    Ok(())
}

#[tokio::test]
async fn generate_mnemonic_returns_a_valid_phrase_and_rejects_invalid_counts() {
    let wallet = super::Wallet::default();
    let generated = wallet
        .generate_mnemonic(tinywallet_bus::wire::GenerateMnemonicRequest { word_count: 12 })
        .await
        .unwrap();
    assert_eq!(generated.word_count, 12);
    assert_eq!(generated.phrase.split_whitespace().count(), 12);
    assert!(!format!("{generated:?}").contains(&generated.phrase));

    let error = wallet
        .generate_mnemonic(tinywallet_bus::wire::GenerateMnemonicRequest { word_count: 13 })
        .await
        .unwrap_err();
    assert!(matches!(error, tinybus::Error::MethodFailed { name, .. }
        if name == "ai.tinyhumans.tinywallet.Error.InvalidInput"));
}

#[tokio::test]
async fn derive_mnemonic_seed_returns_the_standard_seed_and_hides_invalid_phrase() {
    let wallet = super::Wallet::default();
    let response = wallet
        .derive_mnemonic_seed(tinywallet_bus::wire::DeriveMnemonicSeedRequest {
            mnemonic: VECTOR.to_string(),
        })
        .await
        .expect("published BIP-39 phrase derives a seed");
    let seed_hex = hex(&response.seed);
    assert_eq!(
        seed_hex,
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
    );
    assert!(!format!("{response:?}").contains(&seed_hex));

    let invalid = "phrase with a private invalid word";
    let error = wallet
        .derive_mnemonic_seed(tinywallet_bus::wire::DeriveMnemonicSeedRequest {
            mnemonic: invalid.to_string(),
        })
        .await
        .expect_err("an invalid phrase must be rejected");
    assert!(!error.to_string().contains(invalid));
}

#[tokio::test]
async fn module_builds_and_attaches_a_bitcoin_fixture_without_a_node() {
    let wallet = super::Wallet::default();
    let material = secret(Chain::Btc, "m/84'/0'/0'/0/0");
    let account = wallet.derive_account(material.clone()).await.unwrap();
    let transaction = TransactionSpec::Btc {
        from: account.address.clone(),
        to: account.address,
        amount_sat: 100,
        fee_sat: 10,
        utxos: vec![Utxo {
            txid: "11".repeat(32),
            vout: 0,
            value: 1_000,
        }],
    };
    let signed = wallet
        .sign_transaction(SignRequest {
            secret: material,
            transaction: transaction.clone(),
        })
        .await
        .unwrap();
    assert!(signed.txid.is_none());
    let raw = super::decode_hex(&signed.raw).unwrap();
    let signed_transaction: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw).unwrap();
    assert_eq!(
        signed_transaction.version,
        bitcoin::transaction::Version::TWO
    );
    assert_eq!(
        signed_transaction.lock_time,
        bitcoin::absolute::LockTime::ZERO
    );
    assert_eq!(signed_transaction.input.len(), 1);
    assert_eq!(
        signed_transaction.input[0].previous_output.txid.to_string(),
        "11".repeat(32)
    );
    assert_eq!(signed_transaction.input[0].previous_output.vout, 0);
    assert_eq!(signed_transaction.input[0].witness.len(), 2);
    assert_eq!(signed_transaction.output.len(), 2);
    assert_eq!(signed_transaction.output[0].value.to_sat(), 100);
    assert_eq!(signed_transaction.output[1].value.to_sat(), 890);
    assert_eq!(
        signed_transaction.output[0].script_pubkey,
        signed_transaction.output[1].script_pubkey
    );
    let mut unfunded = transaction;
    if let TransactionSpec::Btc { utxos, .. } = &mut unfunded {
        utxos.clear();
    }
    assert!(
        wallet
            .build_unsigned(SigningRequest {
                transaction: unfunded,
                public_key: account.public_key
            })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn module_constructs_native_and_erc20_transactions_with_exact_approval_facts()
-> tinybus::Result<()> {
    use tinybus::{Connection, broker::Broker, transport::memory::MemoryBus};
    let bus = MemoryBus::new();
    let task = Broker::new().spawn(bus.clone());
    let connection = Connection::connect(bus.connect().await?).await?;
    super::setup(connection.clone()).await?;
    let client = Connection::connect(bus.connect().await?).await?;
    let proxy = client.proxy(super::BUS_NAME, super::OBJECT_PATH, super::BUS_NAME)?;
    let public = compressed_public(&evm_key());
    let request = serde_json::json!({
        "public_key":{"key_hex":public}, "chain_id":1,"nonce":7,
        "gas_limit":21000,"gas_price_wei":"30000000000",
        "intent":{"kind":"native_transfer","to":"0x3535353535353535353535353535353535353535","amount_wei":"1000000000000000000"}
    });
    let response: serde_json::Value = proxy
        .call("ConstructEvmTransaction", (request.clone(),))
        .await?;
    assert_eq!(response["approval"]["max_fee_wei"], "630000000000000");
    assert_eq!(
        response["approval"]["max_native_debit_wei"],
        "1000630000000000000"
    );
    assert_eq!(response["transaction"]["to"], request["intent"]["to"]);
    assert_eq!(
        response["unsigned"]["payloads"].as_array().unwrap().len(),
        1
    );
    let mut forbidden = request.clone();
    forbidden["mnemonic"] = serde_json::json!("public-non-secret-rejected-fixture");
    let forbidden: tinybus::Result<serde_json::Value> =
        proxy.call("ConstructEvmTransaction", (forbidden,)).await;
    assert!(forbidden.is_err());
    let wrong_arity: tinybus::Result<serde_json::Value> =
        proxy.call("ConstructEvmTransaction", ()).await;
    assert!(wrong_arity.is_err());
    let mut token = request;
    token["intent"] = serde_json::json!({"kind":"erc20_transfer", "token":"0x1111111111111111111111111111111111111111", "to":"0x3535353535353535353535353535353535353535", "amount_raw":"340282366920938463463374607431768211456"});
    let response: serde_json::Value = proxy.call("ConstructEvmTransaction", (token,)).await?;
    assert_eq!(response["transaction"]["value_wei"], "0");
    assert_eq!(
        response["approval"]["recipient"],
        "0x3535353535353535353535353535353535353535"
    );
    assert_eq!(
        response["approval"]["token_amount_raw"],
        "340282366920938463463374607431768211456"
    );
    assert!(
        response["transaction"]["data_hex"]
            .as_str()
            .unwrap()
            .starts_with("0xa9059cbb")
    );
    task.abort();
    Ok(())
}

#[test]
fn multibyte_malformed_hex_returns_invalid_input_without_panicking() {
    assert!(matches!(
        super::decode_hex("€a"),
        Err(super::Failure::InvalidInput(_))
    ));
}

#[test]
fn a_verified_tron_transfer_builds_and_attaches_its_signature() {
    fn varint(mut value: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            bytes.push(byte);
            if value == 0 {
                return bytes;
            }
        }
    }
    fn bytes_field(number: u64, payload: &[u8]) -> Vec<u8> {
        let mut field = varint((number << 3) | 2);
        field.extend(varint(payload.len() as u64));
        field.extend(payload);
        field
    }
    fn address_bytes(address: &str) -> Vec<u8> {
        let encoded = tinywallet::address::tron::to_hex(address).unwrap();
        (0..encoded.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&encoded[index..index + 2], 16).unwrap())
            .collect()
    }

    const RECIPIENT: &str = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
    let owner = tinywallet::key::derive(Chain::Tron, VECTOR, "m/44'/195'/0'/0/0").unwrap();
    let owner_secret = owner.secret_bytes().to_vec();
    let mut transfer = bytes_field(1, &address_bytes(owner.address()));
    transfer.extend(bytes_field(2, &address_bytes(RECIPIENT)));
    let mut amount = varint(3 << 3);
    amount.extend(varint(1_000_000));
    transfer.extend(amount);

    let mut any = bytes_field(1, b"type.googleapis.com/protocol.TransferContract");
    any.extend(bytes_field(2, &transfer));
    let mut contract = varint(1 << 3);
    contract.extend(varint(1));
    contract.extend(bytes_field(2, &any));
    let raw_data_hex = hex(&bytes_field(11, &contract));
    let expected_txid = tx::tron::recompute_txid(&raw_data_hex).unwrap();
    let spec = TransactionSpec::Tron {
        raw_data_hex,
        expected_to: RECIPIENT.to_string(),
        expected_txid: expected_txid.clone(),
        transfer: tinywallet::wire::TronTransfer::Native {
            amount_sun: 1_000_000,
        },
    };
    let public_key = PublicKey {
        key_hex: compressed_public(&owner_secret),
    };
    let unsigned = build_unsigned(&SigningRequest {
        transaction: spec.clone(),
        public_key: public_key.clone(),
    })
    .unwrap();
    assert_eq!(unsigned.payloads.len(), 1);
    assert_eq!(unsigned.payloads[0].scheme, Scheme::Secp256k1Prehash);
    let signed = attach_signature(&AttachRequest {
        transaction: spec,
        public_key,
        signatures: vec![host_sign(&unsigned.payloads[0].bytes_hex, &owner_secret)],
    })
    .unwrap();
    assert_eq!(signed.txid.as_deref(), Some(expected_txid.as_str()));
    // The module returns only Tron’s 65-byte signature. The host retains the
    // verified raw transaction data and attaches this signature before send.
    assert_eq!(signed.raw.len(), 130);
    assert!(signed.raw.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

#[test]
fn malformed_secrets_and_wire_values_take_their_named_error_paths() {
    let invalid_mnemonic = SecretMaterial {
        mnemonic: "not a valid recovery phrase".to_string(),
        derivation_path: "m/44'/60'/0'/0/0".to_string(),
        chain: Chain::Evm,
    };
    assert!(matches!(
        super::derive(&invalid_mnemonic),
        Err(super::Failure::InvalidInput(_))
    ));

    let invalid_path = secret(Chain::Evm, "not/a/path");
    assert!(matches!(
        super::derive(&invalid_path),
        Err(super::Failure::InvalidInput(_))
    ));

    let unhardened_solana_path = secret(Chain::Solana, "m/44'/501'/0/0'");
    assert!(matches!(
        super::derive(&unhardened_solana_path),
        Err(super::Failure::InvalidInput(_))
    ));

    assert!(matches!(
        super::public_key_hex(Chain::Evm, &[0; 32]),
        Err(super::Failure::BuildFailed(_))
    ));
    assert!(matches!(
        super::ed25519_signing_key(&[0; 31]),
        Err(super::Failure::BuildFailed(_))
    ));
    assert!(matches!(
        super::decode_hex("abc"),
        Err(super::Failure::InvalidInput(_))
    ));
    assert!(matches!(
        super::decode_hex("gg"),
        Err(super::Failure::InvalidInput(_))
    ));
    assert!(matches!(
        super::fixed_hex::<2>("0", "fixture"),
        Err(super::Failure::InvalidInput(_))
    ));
    assert!(matches!(
        super::fixed_hex::<2>("zzzz", "fixture"),
        Err(super::Failure::InvalidInput(_))
    ));

    let mut bad_amount = evm_spec();
    if let TransactionSpec::Evm { value_wei, .. } = &mut bad_amount {
        *value_wei = "not an integer".to_string();
    }
    assert!(matches!(
        build_unsigned(&SigningRequest {
            transaction: bad_amount,
            public_key: PublicKey {
                key_hex: compressed_public(&evm_key())
            },
        }),
        Err(super::Failure::InvalidInput(_))
    ));
}

#[test]
fn helper_rejections_cover_chain_and_signature_mismatches() {
    use super::{Failure, evm_transaction, recovery_of, single_ed25519, solana_transfer};

    let bitcoin = TransactionSpec::Btc {
        from: String::new(),
        to: String::new(),
        amount_sat: 0,
        fee_sat: 0,
        utxos: vec![],
    };
    assert!(matches!(
        evm_transaction(&bitcoin),
        Err(Failure::InvalidInput(_))
    ));
    assert!(matches!(
        solana_transfer(&evm_spec()),
        Err(Failure::InvalidInput(_))
    ));
    assert!(matches!(single_ed25519(&[]), Err(Failure::InvalidInput(_))));
    assert_eq!(
        recovery_of(&Signature::Ed25519 {
            signature_hex: "00".repeat(64),
        }),
        0
    );
    assert!(matches!(super::unknown_kind(), Failure::InvalidInput(_)));

    let solana = tinywallet::key::derive(Chain::Solana, VECTOR, "m/44'/501'/0'/0'").unwrap();
    assert_eq!(
        super::public_key_hex(Chain::Solana, solana.secret_bytes())
            .unwrap()
            .len(),
        64
    );
}

#[tokio::test]
async fn bus_service_methods_cover_the_public_wire_handlers() {
    use tinywallet::wire::{ExportRequest, SignMessageRequest, SignRequest};

    let wallet = super::Wallet::default();
    let key = evm_key();
    let public_key = PublicKey {
        key_hex: compressed_public(&key),
    };
    let spec = evm_spec();

    let unsigned = wallet
        .build_unsigned(SigningRequest {
            transaction: spec.clone(),
            public_key: public_key.clone(),
        })
        .await
        .unwrap();
    let signed = wallet
        .attach_signature(AttachRequest {
            transaction: spec.clone(),
            public_key,
            signatures: vec![host_sign(&unsigned.payloads[0].bytes_hex, &key)],
        })
        .await
        .unwrap();
    assert!(signed.raw.starts_with("0x"));

    let material = secret(Chain::Evm, "m/44'/60'/0'/0/0");
    let account = wallet.derive_account(material.clone()).await.unwrap();
    assert_eq!(
        account.address,
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );

    let one_shot = wallet
        .sign_transaction(SignRequest {
            secret: material.clone(),
            transaction: spec,
        })
        .await
        .unwrap();
    assert_eq!(one_shot, signed);

    let exported = wallet
        .export_key(ExportRequest { secret: material })
        .await
        .unwrap();
    assert_eq!(exported.address, account.address);
    assert_eq!(exported.secret_key_hex, hex(&key));

    let message_signature = wallet
        .sign_message(SignMessageRequest {
            secret: secret(Chain::Evm, "m/44'/60'/0'/0/0"),
            message_hex: hex(&[0x42; 32]),
            scheme: Scheme::Secp256k1Prehash,
        })
        .await
        .unwrap();
    assert!(matches!(message_signature, Signature::Secp256k1 { .. }));

    let rejected = wallet
        .export_key(ExportRequest {
            secret: SecretMaterial {
                mnemonic: "invalid phrase must not leak".to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
                chain: Chain::Evm,
            },
        })
        .await
        .unwrap_err();
    assert_eq!(
        rejected.wire_name(),
        "ai.tinyhumans.tinywallet.Error.InvalidInput"
    );
    assert!(
        !rejected
            .to_string()
            .contains("invalid phrase must not leak")
    );
}

#[tokio::test]
async fn web3_routes_fail_closed_when_the_host_callback_is_unavailable() {
    let error = super::Wallet::default().web3_routes(()).await.unwrap_err();
    assert!(matches!(
        error,
        tinybus::Error::MethodFailed { name, .. }
            if name == "ai.tinyhumans.tinywallet.Error.HostUnavailable"
    ));
}

#[tokio::test]
async fn user_scoped_operations_fail_closed_before_configuration() {
    use tinywallet_bus::wire::{
        Web3CloseRequest, Web3ExecuteRequest, Web3QuoteRequest, Web3ServiceHandle,
        X402CloseRequest, X402ConfigResponse, X402ConfigureRequest, X402PreparePaymentRequest,
        X402RecordPaymentRequest, X402ServiceHandle, X402SummaryRequest,
    };

    let wallet = super::Wallet::default();
    let web3_handle = Web3ServiceHandle {
        handle: "stale-web3".to_string(),
    };
    let x402_handle = X402ServiceHandle {
        handle: "stale-x402".to_string(),
    };
    let web3_quote = || Web3QuoteRequest {
        service: web3_handle.clone(),
        owner: None,
        params: serde_json::json!({}),
    };
    let x402_config = X402ConfigResponse {
        workspace_dir: "/unused".to_string(),
        session_id: "unused".to_string(),
        per_request_max_atomic: 1,
        daily_max_atomic: 1,
        monthly_max_atomic: 1,
    };

    assert!(wallet.web3_configure(()).await.is_err());
    assert!(wallet.web3_routes(()).await.is_err());
    assert!(wallet.web3_swap_quote(web3_quote()).await.is_err());
    assert!(wallet.web3_bridge_quote(web3_quote()).await.is_err());
    assert!(wallet.web3_dapp_quote(web3_quote()).await.is_err());
    assert!(
        wallet
            .web3_execute(Web3ExecuteRequest {
                service: web3_handle.clone(),
                owner: None,
                quote_id: "missing".to_string(),
                evm_max_fee_wei: std::collections::BTreeMap::new(),
                confirmed: true,
                secret: secret(Chain::Evm, "m/44'/60'/0'/0/0"),
            })
            .await
            .is_err()
    );
    assert!(
        wallet
            .web3_close(Web3CloseRequest {
                service: web3_handle,
            })
            .await
            .is_err()
    );
    assert!(
        wallet
            .x402_prepare_payment(X402PreparePaymentRequest {
                service: x402_handle.clone(),
                url: "https://example.invalid".to_string(),
                payment_required: String::new(),
                owner: None,
                additional_secrets: Vec::new(),
                secret: secret(Chain::Evm, "m/44'/60'/0'/0/0"),
                network: None,
            })
            .await
            .is_err()
    );
    assert!(
        wallet
            .x402_record_payment(X402RecordPaymentRequest {
                service: x402_handle.clone(),
                payment_id: "missing".to_string(),
                response_status: 200,
                settlement_response: None,
            })
            .await
            .is_err()
    );
    assert!(
        wallet
            .x402_spending_summary(X402SummaryRequest {
                service: x402_handle.clone(),
            })
            .await
            .is_err()
    );
    assert!(
        wallet
            .x402_configure(X402ConfigureRequest {
                config: x402_config
            })
            .await
            .is_err()
    );
    assert!(
        wallet
            .x402_close(X402CloseRequest {
                service: x402_handle,
            })
            .await
            .is_err()
    );
}

/// Every bus error the service raises names its own error, so a host can
/// tell a refused approval from an unreachable host or a bad input, and
/// carries the message it was given.
#[test]
fn each_bus_error_names_its_kind_and_keeps_its_message() {
    let named = |error: super::BusError| match error {
        super::BusError::MethodFailed { name, message } => (name, message),
        other => panic!("not a method failure: {other:?}"),
    };
    let (name, _) = named(super::host_unavailable());
    assert_eq!(name, "ai.tinyhumans.tinywallet.Error.HostUnavailable");
    for (error, kind) in [
        (super::host_call_failed("m".into()), "HostCallFailed"),
        (super::invalid_input("m".into()), "InvalidInput"),
        (
            super::web3_operation_failed("m".into()),
            "Web3OperationFailed",
        ),
        (
            super::x402_operation_failed("m".into()),
            "X402OperationFailed",
        ),
        (
            super::native_wallet_operation_failed("m".into()),
            "NativeWalletOperationFailed",
        ),
        (super::host_build_failed("m".into()), "BuildFailed"),
    ] {
        let (name, message) = named(error);
        assert!(name.ends_with(kind), "{name} is not {kind}");
        assert_eq!(message, "m");
    }
}

#[test]
fn a_failure_reads_as_its_message() {
    assert_eq!(
        super::failure_message(super::Failure::InvalidInput("bad".into())),
        "bad"
    );
    assert_eq!(
        super::failure_message(super::Failure::BuildFailed("broke".into())),
        "broke"
    );
}
