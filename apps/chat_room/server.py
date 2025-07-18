import threading
import logging
import os
from protocol import TCP, Connection


logging.basicConfig(
    level=logging.WARNING,
    format='%(asctime)s - %(threadName)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

HOST = '127.0.0.1'
PORT = 5006

clients = {}

def broadcast(message, _client=None):
    for client in list(clients.keys()):
        if client != _client:
            try:
                client.send(message)
            except:
                remove_client(client)

def remove_client(client):
    if client in clients:
        nickname = clients.pop(client, "Someone")
        client.close()
        print(f'{nickname} has left the chat.')
        broadcast(f'{nickname} has left the chat.'.encode('utf-8'))

def handle_client(client):
    while True:
        try:
            message = client.recv(1024)
            if message:
                print(f"Received from {clients.get(client, 'Unknown')}: {message.decode('utf-8')}")
                broadcast(message, client)
            else:
                remove_client(client)
                break
        except Exception as e:
            print(f"Error handling client {clients.get(client, 'Unknown')}: {e}")
            remove_client(client)
            break

def start_server():
    server_sock = TCP()
    server_sock.bind((HOST, PORT))
    server_sock.listen()
    print(f"Secure server is listening on {HOST}:{PORT}")
    CERTS_DIR = "certs"
    CERT_FILE = os.path.join(CERTS_DIR, "server-cert.pem")
    KEY_FILE = os.path.join(CERTS_DIR, "server-key.pem")

    while True:
        try:
            conn, address = server_sock.accept(timeout=1.0, tls=True, cert_file=CERT_FILE, key_file=KEY_FILE)
            
            print(f"connection established with {str(address)}")

            conn.send('NICK'.encode('utf-8'))
            nickname = conn.recv(1024).decode('utf-8')

            clients[conn] = nickname

            print(f"Nickname of the client is {nickname}")
            broadcast(f"{nickname} joined the chat!".encode('utf-8'), conn)
            conn.send('Connected to the secure server!'.encode('utf-8'))

            thread = threading.Thread(target=handle_client, args=(conn,))
            thread.start()

        except Exception as e:
            print(f"Error accepting connection: {e}")

if __name__ == "__main__":
    print("Make sure you have generated certificate files (server-cert.pem, server-key.pem) in cert directory.")
    start_server()