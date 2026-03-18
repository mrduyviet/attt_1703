def rc4_ksa(key, n=256):
    """Giai đoạn hoán vị khởi tạo (KSA)"""
    s = list(range(n))
    j = 0
    keylen = len(key)
    for i in range(n):
        j = (j + s[i] + key[i % keylen]) % n
        s[i], s[j] = s[j], s[i]
    return s

def rc4_prga(s, plaintext_len, n=256):
    """Giai đoạn tạo dòng khóa (PRGA)"""
    i = 0
    j = 0
    keystream = []
    for _ in range(plaintext_len):
        i = (i + 1) % n
        j = (j + s[i]) % n
        s[i], s[j] = s[j], s[i]
        t = (s[i] + s[j]) % n
        keystream.append(s[t])
    return keystream

def rc4_encrypt(plaintext, key, n=256):
    """Mã hóa chuỗi văn bản bằng RC4"""
    s = rc4_ksa(key, n)
    keystream = rc4_prga(s, len(plaintext), n)
    ciphertext = []
    for char, k in zip(plaintext, keystream):
        ciphertext.append(ord(char) ^ k)
    return keystream, ciphertext

# Thông số bài toán
S_init = list(range(10))
K = [4, 5, 7, 10]
msg = "cybersecurity"

# Thực hiện mã hóa (N=10)
k_stream, encrypted = rc4_encrypt(msg, K, n=10)

print(f"Dòng khóa tạo ra: {k_stream}")
print(f"Bản mã (Thập phân): {encrypted}")
print(f"Bản mã (Ký tự): {''.join(chr(c) for c in encrypted)}")
