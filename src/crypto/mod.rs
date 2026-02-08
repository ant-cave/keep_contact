use aes_gcm::aead::{Aead, AeadCore, OsRng};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng as Ed25519OsRng;
use std::sync::Mutex;

// 硬编码测试密钥 - MVP阶段用,后续要改成动态生成
pub const TEST_KEY: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
];

// 全局密钥对 - MVP阶段用Mutex保护,后续可能改成线程安全方案
static STATIC_KEYPAIR: Mutex<Option<SigningKey>> = Mutex::new(None);

// 生成静态密钥对 - 仅内存存储,程序重启就没了
pub fn generate_static_keypair() -> anyhow::Result<()> {
    let mut keypair_guard = STATIC_KEYPAIR
        .lock()
        .map_err(|e| anyhow::anyhow!("获取锁失败: {}", e))?;

    // 已经生成过就别重复生成了,避免浪费
    if keypair_guard.is_some() {
        return Ok(());
    }

    let keypair = SigningKey::generate(&mut Ed25519OsRng);
    *keypair_guard = Some(keypair);
    Ok(())
}

// 获取公钥的十六进制字符串表示
pub fn get_public_key_hex() -> anyhow::Result<String> {
    let keypair_guard = STATIC_KEYPAIR
        .lock()
        .map_err(|e| anyhow::anyhow!("获取锁失败: {}", e))?;

    let keypair = keypair_guard
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("密钥对未初始化,请先调用generate_static_keypair"))?;

    let verifying_key: VerifyingKey = keypair.verifying_key();
    Ok(hex::encode(verifying_key.as_bytes()))
}

// 对数据进行签名
pub fn sign_data(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let keypair_guard = STATIC_KEYPAIR
        .lock()
        .map_err(|e| anyhow::anyhow!("获取锁失败: {}", e))?;

    let keypair = keypair_guard
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("密钥对未初始化,请先调用generate_static_keypair"))?;

    let signature = keypair.sign(data);
    Ok(signature.to_bytes().to_vec())
}

// 验证签名
pub fn verify_signature(pubkey_hex: &str, data: &[u8], signature: &[u8]) -> anyhow::Result<bool> {
    let pubkey_bytes =
        hex::decode(pubkey_hex).map_err(|e| anyhow::anyhow!("公钥十六进制解码失败: {}", e))?;

    // 转换成固定大小数组
    let pubkey_array: [u8; 32] = pubkey_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("公钥长度错误,应该是32字节"))?;

    let pubkey = VerifyingKey::from_bytes(&pubkey_array)
        .map_err(|e| anyhow::anyhow!("公钥格式错误: {}", e))?;

    // 签名也转成固定大小数组
    let sig_array: [u8; 64] = signature
        .try_into()
        .map_err(|_| anyhow::anyhow!("签名长度错误,应该是64字节"))?;

    let sig = Signature::from_bytes(&sig_array);

    match pubkey.verify(data, &sig) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

// AES-GCM加密 - 返回(密文, nonce)
pub fn encrypt_aes_gcm(key: [u8; 32], plaintext: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let cipher_key = Key::<Aes256Gcm>::from_slice(&key);
    let cipher = Aes256Gcm::new(cipher_key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| anyhow::anyhow!("加密失败: {}", e))?;

    Ok((ciphertext, nonce.to_vec()))
}

// AES-GCM解密
pub fn decrypt_aes_gcm(key: [u8; 32], ciphertext: &[u8], nonce: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher_key = Key::<Aes256Gcm>::from_slice(&key);
    let cipher = Aes256Gcm::new(cipher_key);

    let nonce_arr = Nonce::from_slice(nonce);
    let plaintext = cipher
        .decrypt(nonce_arr, ciphertext)
        .map_err(|e| anyhow::anyhow!("解密失败: {}", e))?;

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let plaintext = b"Hello, World!";
        let key = TEST_KEY;

        let (ciphertext, nonce) = encrypt_aes_gcm(key, plaintext).expect("加密失败");
        let decrypted = decrypt_aes_gcm(key, &ciphertext, &nonce).expect("解密失败");

        assert_eq!(plaintext.to_vec(), decrypted, "解密后应该和原文一致");
    }

    #[test]
    fn test_sign_verify() {
        generate_static_keypair().expect("生成密钥对失败");

        let data = b"test message";
        let pubkey_hex = get_public_key_hex().expect("获取公钥失败");
        let signature = sign_data(data).expect("签名失败");

        let is_valid = verify_signature(&pubkey_hex, data, &signature).expect("验证失败");
        assert!(is_valid, "签名验证应该成功");

        // 伪造数据验证应该失败
        let fake_data = b"fake message";
        let is_valid_fake = verify_signature(&pubkey_hex, fake_data, &signature).expect("验证失败");
        assert!(!is_valid_fake, "伪造数据验证应该失败");
    }

    #[test]
    fn test_keypair_not_initialized() {
        // 先重置一下,确保没有初始化
        {
            let mut keypair_guard = STATIC_KEYPAIR.lock().unwrap();
            *keypair_guard = None;
        }

        let result = get_public_key_hex();
        assert!(result.is_err(), "未初始化应该返回错误");
    }
}
