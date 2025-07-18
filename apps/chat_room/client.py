import threading
import sys
import logging
from protocol import TCP


logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(threadName)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

running = True
CA_CERT_FILE = "ca-cert.pem"

def receive(conn):
    global running
    while running:
        try:
            message = conn.recv(1024)
            if not message:
                print("\nDisconnected from server.")
                running = False
                break
            
            print(message.decode('utf-8'))
            sys.stdout.flush()

        except Exception as e:
            if running:
                print(f"\nAn error occurred: {e}")
            running = False
            break

def write(conn, nickname):
    global running
    conn.send(nickname.encode('utf-8'))
    
    while running:
        try:
            if not running:
                break
            message_text = input()
            message = f'{nickname}: {message_text}'
            conn.send(message.encode('utf-8'))
        except (EOFError, KeyboardInterrupt):
            running = False
        except Exception as e:            
            if running:
                print(f"Message could not be sent: {e}")
            running = False

def main():
    global running
    nickname = input("Choose your nickname: ")
    HOST = '127.0.0.1'
    PORT = 5006
    tcp_manager = TCP()

    try:
        client = tcp_manager.connect((HOST, PORT))
    
    except Exception as e:
        print(f"Failed to connect to secure server: {e}")
        return
    

    try:
        initial_request = client.recv(1024).decode('utf-8')
        if initial_request == 'NICK':
            
            receive_thread = threading.Thread(target=receive, args=(client,))
            write_thread = threading.Thread(target=write, args=(client, nickname))
            
            receive_thread.start()
            write_thread.start()

            write_thread.join()

        else:
            print("Server did not ask for nickname. Closing.")

    except KeyboardInterrupt:
        print("\n[!] Keyboard interrupt received. Shutting down...")
    except Exception as e:
        print(f"\nAn error occurred: {e}")
    finally:
        running = False
        if client:
            print("Closing connection...")
            client.close() # or reset()
        
        if receive_thread and receive_thread.is_alive():
            receive_thread.join(timeout=1.0)
        
        print("Client shutdown complete.")

if __name__ == "__main__":
    print("Make sure you have the 'ca-cert.pem' file in cert directory.")
    main()
