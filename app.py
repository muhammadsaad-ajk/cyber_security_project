from flask import Flask, render_template, request, send_from_directory
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
import os
import base64

app = Flask(__name__)

# Folders for file handling
UPLOAD_FOLDER = "uploads"
PROCESSED_FOLDER = "processed"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(PROCESSED_FOLDER, exist_ok=True)

# ==========================================
# 1. AES Setup (Symmetric - Fast)
# ==========================================
aes_key = Fernet.generate_key()
aes_cipher = Fernet(aes_key)

# ==========================================
# 2. RSA Setup (Asymmetric - Secure)
# ==========================================
# Generate Private Key
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
# Generate Public Key
public_key = private_key.public_key()

# --- PRINT KEYS TO TERMINAL (For Presentation Demo) ---
print("\n" + "="*40)
print("DEMO MODE: RSA KEYS GENERATED")
print("="*40)
pem = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
print(pem.decode())
print("="*40 + "\n")

# --- RSA Helper Functions ---
def rsa_encrypt_text(text):
    """Encrypts text using the Public Key"""
    data = text.encode('utf-8')
    try:
        encrypted = public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return base64.b64encode(encrypted).decode('utf-8')
    except ValueError:
        return "Error: Text too long for RSA."

def rsa_decrypt_text(text):
    """Decrypts text using the Private Key"""
    try:
        data = base64.b64decode(text.encode('utf-8'))
        original = private_key.decrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return original.decode('utf-8')
    except Exception:
        return "Decryption Failed (Invalid Key or Data)"

@app.route("/", methods=["GET", "POST"])
def home():
    result = ""
    file_url = None

    if request.method == "POST":
        action = request.form.get("action")
        method = request.form.get("method") 
        text = request.form.get("text", "").strip()
        file = request.files.get("file")

        # --- Process Text Input ---
        if text:
            try:
                if method == "AES":
                    result = aes_cipher.encrypt(text.encode()).decode() if action == "encrypt" else aes_cipher.decrypt(text.encode()).decode()
                elif method == "RSA": 
                    result = rsa_encrypt_text(text) if action == "encrypt" else rsa_decrypt_text(text)
            except Exception as e:
                result = f"Failed to {action}: {str(e)}"

        # --- Process File Input ---
        elif file:
            input_path = os.path.join(UPLOAD_FOLDER, file.filename)
            output_filename = f"{action}_{method}_{file.filename}"
            output_path = os.path.join(PROCESSED_FOLDER, output_filename)
            file.save(input_path)

            try:
                with open(input_path, "rb") as f:
                    data = f.read()

                processed = b""
                if method == "AES":
                    processed = aes_cipher.encrypt(data) if action == "encrypt" else aes_cipher.decrypt(data)
                
                elif method == "RSA": 
                    if action == "encrypt":
                        if len(data) > 190: 
                            result = "Error: File too large for RSA. Use AES for files."
                        else:
                            processed = public_key.encrypt(
                                data,
                                padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
                            )
                    else:
                        processed = private_key.decrypt(
                            data,
                            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
                        )

                if processed:
                    with open(output_path, "wb") as f:
                        f.write(processed)
                    file_url = f"/download/{output_filename}"

            except Exception:
                if not result:
                    result = f"Failed to process file! (RSA limit or wrong key)"

        else:
            result = "Please provide text or upload a file."

    return render_template("index.html", result=result, file_url=file_url)

@app.route("/download/<filename>")
def download_file(filename):
    return send_from_directory(PROCESSED_FOLDER, filename, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)