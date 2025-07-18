# Constants for Flags
FIN_FLAG = 1
SYN_FLAG = 2
RST_FLAG = 4
ACK_FLAG = 8

# Constants for Options
OPTION_KIND_EOL = 0
OPTION_KIND_NOP = 1
OPTION_KIND_TIMESTAMP = 8


def is_seq_less(a, b):
    return (a < b and b - a < 2**31) or (a > b and a - b > 2**31)

def is_seq_greater(a, b):
    return (a > b and a - b < 2**31) or (a < b and b - a > 2**31)


class State:
    CLOSED = "CLOSED"
    LISTEN = "LISTEN" # just server
    SYN_SENT = "SYN_SENT" # just client
    SYN_RECV = "SYN_RECV" # just server
    ESTABLISHED = "ESTABLISHED"
    FIN_WAIT_1 = "FIN_WAIT_1" # for fin sender(active)
    FIN_WAIT_2 = "FIN_WAIT_2" # for fin sender(active)
    CLOSE_WAIT = "CLOSE_WAIT" # for fin receiver
    LAST_ACK = "LAST_ACK" # for fin receiver
    TIME_WAIT = "TIME_WAIT" # for fin sender(active)


MTU = 1500
MAX_PAYLOAD_SIZE = 1400 # Maximum payload size per packet
RETRANSMISSION_TIMEOUT_INITIAL = 1.0  # Initial timeout before first RTT measurement
RECEIVE_BUFFER_SIZE = 65535 # Our receive buffer size(not used in this code)
TIME_WAIT_DURATION = 2.0
HANDSHAKE_TIMEOUT = 5.0
OUTBOUND_BUFFER_MAX_CHUNKS = 100
PERSIST_TIMER_INITIAL = 1.0 # Initial timeout for persist timer
INACTIVITY_TIMEOUT = 60.0 # 1 minute inactivity timeout
DELAYED_ACK_TIMEOUT = 0.1


# Constants for Dynamic RTO Calculation
ALPHA = 0.125
BETA = 0.25
K_RTO = 4