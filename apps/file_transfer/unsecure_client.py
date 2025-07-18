import os
import time
import logging
from protocol import TCP
HOST = '127.0.0.1'
PORT = 12345
BUFFER_SIZE = 32 * 1024


logging.basicConfig(
    level=logging.WARNING,
    format='%(asctime)s - %(threadName)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

def main():
    filepath = input("Enter the path to the file you want to send: ")

    if not os.path.exists(filepath):
        print(f"[-] Error: File '{filepath}' not found.")
        return

    filename = os.path.basename(filepath)
    filesize = os.path.getsize(filepath)
    
    print(f"[*] Preparing to send '{filename}' ({filesize} bytes)...")

    try:
        client_manager = TCP()
        conn = client_manager.connect((HOST, PORT))
        print(f"[+] Connected to server at {HOST}:{PORT}")

        conn.send(filename.encode() + b'\0')
        print(f"[*] Sent filename: {filename}")

        bytes_sent = 0
        with open(filepath, 'rb') as f:
            while True:
                data = f.read(BUFFER_SIZE)
                if not data:
                    break
                conn.send(data)
                bytes_sent += len(data)
                progress = (bytes_sent / filesize) * 100
                print(f"\r[*] Sending... {progress:.2f}% complete", end="")
        
        print("\n[+] File sent successfully.")

    except Exception as e:
        print(f"\n[!] An error occurred: {e}")
    finally:
        print("[*] Closing connection...")
        time.sleep(5) 
        if 'conn' in locals():
            conn.close()
        if 'client_manager' in locals():
            client_manager.close()
        print("[-] Connection closed.")

if __name__ == "__main__":
    main()