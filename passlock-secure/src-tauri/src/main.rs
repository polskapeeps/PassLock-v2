use tauri::Manager;
use aes_gcm::{Aes256Gcm, Key, Nonce};
use aes_gcm::aead::{Aead, NewAead};
use argon2::{Argon2, PasswordHasher};

#[tauri::command]
async fn encrypt_vault(data: String, password: String) -> Result<String, String> {
    // Use Argon2 for key derivation
    let salt = generate_salt();
    let key = derive_key(&password, &salt)?;
    
    // Encrypt with AES-GCM
    let cipher = Aes256Gcm::new(Key::from_slice(&key));
    let nonce = generate_nonce();
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), data.as_bytes())
        .map_err(|e| e.to_string())?;
    
    Ok(base64::encode([&salt[..], &nonce[..], &ciphertext[..]].concat()))
}

#[tauri::command]
async fn decrypt_vault(encrypted: String, password: String) -> Result<String, String> {
    let data = base64::decode(encrypted).map_err(|e| e.to_string())?;
    let (salt, nonce, ciphertext) = split_data(&data);
    
    let key = derive_key(&password, salt)?;
    let cipher = Aes256Gcm::new(Key::from_slice(&key));
    
    let plaintext = cipher.decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|e| e.to_string())?;
    
    Ok(String::from_utf8(plaintext).map_err(|e| e.to_string())?)
}

#[tauri::command]
async fn save_to_keychain(service: String, account: String, password: String) -> Result<(), String> {
    let entry = keyring::Entry::new(&service, &account)?;
    entry.set_password(&password)?;
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            encrypt_vault,
            decrypt_vault,
            save_to_keychain
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}