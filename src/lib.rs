use aes_gcm::{aead::{Aead, generic_array::GenericArray}, Aes256Gcm, KeyInit, Nonce};
use base64::prelude::{BASE64_STANDARD, Engine};
use rand::{rngs::OsRng, Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rsa::{pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey}, Oaep, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use serde::{Serialize, Deserialize};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(Serialize, Deserialize)]
struct RsaKeyPair {
    public_key: String,
    private_key: String
}

#[derive(Serialize, Deserialize)]
struct EncryptAesResult {
    encrypted: String,
    nonce: String
}

#[wasm_bindgen]
pub fn generate_aes_key() -> Result<String, String> {
    const AES_256_KEY_LEN: usize = 32;

    let mut rng = ChaCha20Rng::from_rng(OsRng)
        .map_err(|e| format!("{}", e))?;

    // Generate key of base64
    let mut key_bytes = [0u8; AES_256_KEY_LEN];
    rng.fill(&mut key_bytes);
    let key = BASE64_STANDARD.encode(&key_bytes.to_vec());

    Ok(key)
}

#[wasm_bindgen]
pub fn generate_rsa_keypair() -> Result<String, String> {
    const RSA_KEY_BITS: usize = 2048;

    let mut rng = ChaCha20Rng::from_rng(OsRng)
        .map_err(|e| format!("{}", e))?;

    // Generating private key
    let private_key = RsaPrivateKey::new(&mut rng, RSA_KEY_BITS)
        .map_err(|e| format!("{}", e))?;
    let private_key_pem = private_key.to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| format!("{}", e))?
        .to_string();

    // Generating public key
    let public_key = RsaPublicKey::from(&private_key);
    let public_key_pem = public_key.to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| format!("{}", e))?
        .to_string();

    // Creating key pair
    let key_pair = RsaKeyPair {
        private_key: private_key_pem,
        public_key: public_key_pem
    };

    // Serializing key pair
    let serialized_key_pair = serde_json::to_string(&key_pair)
        .map_err(|e| format!("{}", e))?;

    Ok(serialized_key_pair)
}

#[wasm_bindgen]
pub fn aes_encrypt(data: &str, key_base64: &str) -> Result<String, String>{
    const NONCE_LEN: usize = 12;

    let mut rng = ChaCha20Rng::from_rng(OsRng)
        .map_err(|e| format!("{}", e))?;

    let data_bytes = data.as_bytes();

    // Converting key
    let key_vec = BASE64_STANDARD.decode(&key_base64)
        .map_err(|e| format!("{}", e))?;
    let key_bytes = key_vec.as_slice();
    let key = GenericArray::from_slice(&key_bytes);

    // Generating nonce
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let nonce_base64 = BASE64_STANDARD.encode(&nonce_bytes.to_vec());

    // Encryption
    let cipher = Aes256Gcm::new(&key);
    let encrypted = cipher.encrypt(&nonce, data_bytes)
        .map_err(|e| format!("{}", e))?;
    let encrypted_base64 = BASE64_STANDARD.encode(&encrypted);

    // Creating encrypt result
    let encrypt_result = EncryptAesResult {
        encrypted: encrypted_base64,
        nonce: nonce_base64
    };

    // Serializing encrypt result
    let serialized_encrypt_result = serde_json::to_string(&encrypt_result)
        .map_err(|e| format!("{}", e))?;

    Ok(serialized_encrypt_result)
}

#[wasm_bindgen]
pub fn aes_decrypt(encrypted_base64: &str, key_base64: &str, nonce_base64: &str) -> Result<String, String>{
    // Decoding data
    let data_vec = BASE64_STANDARD.decode(&encrypted_base64)
        .map_err(|e| format!("{}", e))?;
    let data_bytes = data_vec.as_slice();

    // Converting key
    let key_vec = BASE64_STANDARD.decode(&key_base64)
        .map_err(|e| format!("{}", e))?;
    let key_bytes = key_vec.as_slice();
    let key = GenericArray::from_slice(&key_bytes);

    // Converting nonce
    let nonce_vec = BASE64_STANDARD.decode(&nonce_base64)
        .map_err(|e| format!("{}", e))?;
    let nonce_bytes = nonce_vec.as_slice();
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Decryption
    let cipher = Aes256Gcm::new(&key);
    let decrypted = cipher.decrypt(&nonce, data_bytes)
        .map_err(|e| format!("{}", e))?;
    let decrypted_data = String::from_utf8(decrypted)
        .map_err(|e| format!("{}", e))?;

    Ok(decrypted_data)
}

#[wasm_bindgen]
pub fn rsa_encrypt(data: &str, public_key_pem: &str) -> Result<String, String> {
    let mut rng = ChaCha20Rng::from_rng(OsRng)
        .map_err(|e| format!("{}", e))?;

    // Instancing oaep
    let oaep_scheme = Oaep {
        digest: Box::new(Sha256::default()),
        mgf_digest: Box::new(Sha256::default()),
        label: None
    };

    // Converting public key
    let public_key = RsaPublicKey::from_pkcs1_pem(&public_key_pem)
        .map_err(|e| format!("{}", e))?;

    // Encryption
    let encrypted = public_key.encrypt(&mut rng, oaep_scheme, &data.as_bytes()[..])
        .map_err(|e| format!("{}", e))?;
    let encrypted_base64 = BASE64_STANDARD.encode(&encrypted);

    Ok(encrypted_base64)
}

#[wasm_bindgen]
pub fn rsa_decrypt(encrypted_base64: &str, private_key_pem: &str) -> Result<String, String> {
    // Instancing oaep
    let oaep_scheme = Oaep {
        digest: Box::new(Sha256::default()),
        mgf_digest: Box::new(Sha256::default()),
        label: None
    };

    // Decoding data
    let data_vec = BASE64_STANDARD.decode(&encrypted_base64)
        .map_err(|e| format!("{}", e))?;

    // Converting private key
    let private_key = RsaPrivateKey::from_pkcs1_pem(&private_key_pem)
        .map_err(|e| format!("{}", e))?;

    // Decryption
    let decrypted = private_key.decrypt(oaep_scheme, &data_vec[..])
        .map_err(|e| format!("{}", e))?;
    let decrypted_data = String::from_utf8(decrypted)
        .map_err(|e| format!("{}", e))?;

    Ok(decrypted_data)
}

#[wasm_bindgen]
pub fn rsa_sign(data: &str, private_key_pem: &str) -> Result<String, String>{
    let mut hasher = Sha256::default();

    // Instancing pkcs1v15 sign
    let sign_scheme = Pkcs1v15Sign {
        hash_len: Some(32),
        prefix: Box::new([])
    };

    // Converting private key
    let private_key = RsaPrivateKey::from_pkcs1_pem(&private_key_pem)
        .map_err(|e| format!("{}", e))?;

    // Hashing data
    hasher.update(data);
    let hash = hasher.finalize();

    // Generating signature
    let signature = private_key.sign(sign_scheme, &hash)
        .map_err(|e| format!("{}", e))?;
    let signature_base64 = BASE64_STANDARD.encode(&signature);

    Ok(signature_base64)
}

#[wasm_bindgen]
pub fn rsa_verify(data: &str, public_key_pem: &str, signature_base64: &str) -> Result<bool, String> {
    let mut hasher = Sha256::default();

    // Instancing pkcs1v15 sign
    let sign_scheme = Pkcs1v15Sign {
        hash_len: Some(32),
        prefix: Box::new([])
    };

    // Hashing data
    hasher.update(data);
    let hash = hasher.finalize();

    // Converting public key
    let public_key = RsaPublicKey::from_pkcs1_pem(&public_key_pem)
        .map_err(|e| format!("{}", e))?;

    // Converting signature
    let signature = BASE64_STANDARD.decode(&signature_base64)
        .map_err(|e| format!("{}", e))?;

    // Verification
    let verify = match public_key.verify(sign_scheme, &hash, &signature[..]) {
        Ok(_) => true,
        Err(_) => false
    };

    Ok(verify)
}