import os
import threading
import socket
import logging
from protocol import TCP, Connection

HOST = '127.0.0.1'
PORT = 12345
BUFFER_SIZE = 32 * 1024
CERTS_DIR = "certs"
CERT_FILE = os.path.join(CERTS_DIR, "server-cert.pem")
KEY_FILE = os.path.join(CERTS_DIR, "server-key.pem")

logging.basicConfig(
    level=logging.WARNING,
    format='%(asctime)s - %(threadName)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)


def handle_client(conn: Connection, addr: tuple):
    print(f"[+] New connection from {addr}")
    try:
        filename_bytes = b''
        while True:
            try:
                chunk = conn.recv(1, timeout=20.0)
                if chunk == b'\0' or not chunk:
                    break
                filename_bytes += chunk
            except socket.timeout:
                print(f"[-] Timed out waiting for filename from {addr}")
                return
        
        filename = filename_bytes.decode()
        if not filename:
            print(f"[-] Client {addr} did not send a filename.")
            return
            
        print(f"[*] Receiving file '{filename}' from {addr}")
        
        received_filename = f"received_{filename}"
        
        bytes_received = 0
        with open(received_filename, 'wb') as f:
            while True:
                try:
                    data = conn.recv(BUFFER_SIZE, timeout=20.0)
                    if not data:
                        break
                    f.write(data)
                    bytes_received += len(data)
                    print(f"\r{addr} [*] Received {bytes_received} bytes...")
                except socket.timeout:
                    print(f"\n[-] Timed out waiting for data from {addr}. File might be incomplete.")
                    break

        print(f"\n[+] File '{received_filename}' received successfully ({bytes_received} bytes).")

    except Exception as e:
        print(f"[!] An error occurred with client {addr}: {e}")
    finally:
        print(f"\n[-] Closing connection with {addr}")
        conn.reset()

def main():
    server_sock = TCP()
    server_sock.bind((HOST, PORT))
    server_sock.listen()
    print(f"[*] Server listening on {HOST}:{PORT}")

    try:
        while True:
            try:
                connection, address = server_sock.accept(timeout=1.0, tls=True, cert_file=CERT_FILE, key_file=KEY_FILE)
                
                print(f"[+] Accepted connection from {address}")
                
                thread = threading.Thread(target=handle_client, args=(connection, address))
                thread.daemon = True
                thread.start()
            
            except socket.timeout:
                continue
            except Exception as e:
                print(f"[!] Error accepting connection: {e}")

    except KeyboardInterrupt:
        print("\n[*] Server is shutting down.")
    finally:
        server_sock.close()
        print("[-] Server shut down complete.")

if __name__ == "__main__":
    print("Make sure you have generated certificate files (server-cert.pem, server-key.pem) in certs directory.")
    main()