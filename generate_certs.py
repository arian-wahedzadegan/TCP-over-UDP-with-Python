import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

# Create a private key and a self-signed certificate for the Certificate Authority (CA) 

# 1: Generate a private key for the CA
ca_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# 2: Define the CA's distinguished name (DN)
ca_subject = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, u"IR"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Isfahan"),
    x509.NameAttribute(NameOID.LOCALITY_NAME, u"Isfahan"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"My Test CA"),
    x509.NameAttribute(NameOID.COMMON_NAME, u"mytestca.com"),
])

# 3: Create a self-signed certificate for the CA
ca_cert = x509.CertificateBuilder().subject_name(
            ca_subject).issuer_name(ca_subject).public_key(ca_private_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(datetime.datetime.now(datetime.timezone.utc)
        ).not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True,
        ).sign(ca_private_key, hashes.SHA256())


# Create a private key and a Certificate Signing Request (CSR) for the server 

# 1: Generate a private key for the server
server_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


# 2: Define the server's distinguished name (DN)
server_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"IR"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Isfahan"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Isfahan"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"My Organization"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"localhost"),
    ])

# 3: Create a Certificate Signing Request (CSR)
csr = x509.CertificateSigningRequestBuilder().subject_name(
        server_subject).add_extension(x509.SubjectAlternativeName([x509.DNSName(u"localhost")]), critical=False).sign(server_private_key, hashes.SHA256())


# Sign the server's CSR with the CA's private key to issue the final certificate 

server_cert = x509.CertificateBuilder().subject_name(
        csr.subject
    ).issuer_name(
        ca_cert.subject  # The issuer is our CA
    ).public_key(
        csr.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName(u"localhost")]),
        critical=False,
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True,
    ).add_extension(
        x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False,
                    data_encipherment=False, key_agreement=False, encipher_only=False,
                    decipher_only=False, crl_sign=False, key_cert_sign=False), critical=True
    ).add_extension(
        x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
    ).sign(ca_private_key, hashes.SHA256())


# Save all keys and certificates to PEM files :

pkcs8_format = serialization.PrivateFormat.PKCS8
no_encryption = serialization.NoEncryption()

with open("certs/ca-key.pem", "wb") as f:
    f.write(ca_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=pkcs8_format,
        encryption_algorithm=no_encryption,
    ))

with open("certs/ca-cert.pem", "wb") as f:
    f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

with open("certs/server-key.pem", "wb") as f:
    f.write(server_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=pkcs8_format,
        encryption_algorithm=no_encryption,
    ))

with open("certs/server-cert.pem", "wb") as f:
    f.write(server_cert.public_bytes(serialization.Encoding.PEM))

print("Certificate files (ca-key.pem, ca-cert.pem, server-key.pem, server-cert.pem) created successfully.")