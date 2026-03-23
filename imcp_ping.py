from socket import *
import os
import sys
import struct
import time
import select

# Constants
ICMP_ECHO_REQUEST = 8   # ICMP type for Echo Request
ICMP_ECHO_REPLY   = 0   # ICMP type for Echo Reply
TIMEOUT           = 1   # Wait up to 1 second for a reply
DEFAULT_COUNT     = 4   # Default number of pings to send


# Checksum
def checksum(data: bytes) -> int:
    """
    Compute the Internet checksum over 'data' (bytes).
    RFC 1071: one's complement sum of 16-bit words, then one's complement.
    """
    csum = 0
    count_to = (len(data) // 2) * 2  # round down to even byte count
    count = 0

    while count < count_to:
        val = data[count + 1] * 256 + data[count]
        csum += val
        csum &= 0xFFFFFFFF
        count += 2

    if count_to < len(data):
        csum += data[-1]
        csum &= 0xFFFFFFFF

    csum = (csum >> 16) + (csum & 0xFFFF)
    csum += (csum >> 16)

    answer = ~csum & 0xFFFF

    answer = (answer >> 8) | ((answer << 8) & 0xFF00)
    return answer


# receiveOnePing
def receiveOnePing(my_socket: socket, packet_id: int, timeout: float,
                   dest_addr: str) -> float | str:
    time_left = timeout

    while True:
        started_select = time.time()
        ready = select.select([my_socket], [], [], time_left)
        how_long_in_select = time.time() - started_select

        if not ready[0]:                      # select timed out
            return "Request timed out."

        time_received = time.time()

        recv_packet, addr = my_socket.recvfrom(1024)

        ip_header_len = (recv_packet[0] & 0x0F) * 4   # bytes
        icmp_header_start = ip_header_len

        # Parse ICMP header: type(1B) code(1B) checksum(2B) id(2B) seq(2B)
        icmp_type, icmp_code, icmp_checksum, recv_id, seq_num = struct.unpack(
            "bbHHh", recv_packet[icmp_header_start : icmp_header_start + 8]
        )

        ttl = recv_packet[8]

        if icmp_type == ICMP_ECHO_REPLY and recv_id == packet_id:
            # The payload starts after the 8-byte ICMP header
            payload_start = icmp_header_start + 8
            time_sent = struct.unpack("d", recv_packet[payload_start : payload_start + 8])[0]
            rtt_ms = (time_received - time_sent) * 1000.0
            return rtt_ms, ttl, seq_num

        time_left -= how_long_in_select
        if time_left <= 0:
            return "Request timed out."


# sendOnePing
def sendOnePing(my_socket: socket, dest_addr: str, packet_id: int,
                seq_num: int) -> None:

    header = struct.pack("bbHHh", ICMP_ECHO_REQUEST, 0, 0, packet_id, seq_num)
    data = struct.pack("d", time.time())

    my_checksum = checksum(header + data)

    header = struct.pack("bbHHh", ICMP_ECHO_REQUEST, 0,
                         htons(my_checksum), packet_id, seq_num)

    packet = header + data
    my_socket.sendto(packet, (dest_addr, 1))


# doOnePing
def doOnePing(dest_addr: str, packet_id: int, seq_num: int,
              timeout: float = TIMEOUT):
    icmp_proto = getprotobyname("icmp")

    my_socket = socket(AF_INET, SOCK_RAW, icmp_proto)

    try:
        sendOnePing(my_socket, dest_addr, packet_id, seq_num)
        result = receiveOnePing(my_socket, packet_id, timeout, dest_addr)
    finally:
        my_socket.close()

    return result


# ping  (main driver)
def ping(host: str, count: int = DEFAULT_COUNT, timeout: float = TIMEOUT) -> None:

    dest_addr = gethostbyname(host)
    print(f"PING {host} ({dest_addr}): {count} packets\n")

    packet_id = os.getpid() & 0xFFFF

    rtts = []           
    packets_sent = 0
    packets_received = 0

    for seq in range(1, count + 1):
        packets_sent += 1
        result = doOnePing(dest_addr, packet_id, seq, timeout)

        if isinstance(result, str):
            # Timeout
            print(f"  Seq {seq}: {result}")
        else:
            rtt_ms, ttl, seq_num = result
            packets_received += 1
            rtts.append(rtt_ms)
            print(f"  Reply from {dest_addr}: seq={seq_num}  TTL={ttl}  "
                  f"RTT={rtt_ms:.3f} ms")

        if seq < count:
            time.sleep(1)   

    # Summary statistics  (Optional Exercise 1)
    print()
    print(f"--- {host} ping statistics ---")
    loss_pct = 100.0 * (packets_sent - packets_received) / packets_sent
    print(f"{packets_sent} packets transmitted, {packets_received} received, "
          f"{loss_pct:.0f}% packet loss")

    if rtts:
        print(f"RTT  min={min(rtts):.3f} ms  avg={sum(rtts)/len(rtts):.3f} ms  "
              f"max={max(rtts):.3f} ms")
    else:
        print("No replies received – RTT statistics unavailable.")


# Entry point
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: sudo python3 {sys.argv[0]} <host> [count]")
        print(f"Example: sudo python3 {sys.argv[0]} google.com 4")
        sys.exit(1)

    target_host = sys.argv[1]
    ping_count  = int(sys.argv[2]) if len(sys.argv) >= 3 else DEFAULT_COUNT

    try:
        ping(target_host, count=ping_count)
    except PermissionError:
        print("\nERROR: Raw sockets require root privileges.")
        print("Please run:  sudo python3 icmp_ping.py <host>")
        sys.exit(1)
    except gaierror as e:
        print(f"\nERROR: Could not resolve host '{target_host}': {e}")
        sys.exit(1)