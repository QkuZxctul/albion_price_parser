import scapy.all
import json
import time
from pprint import pprint

from .photon_decoder import PhotonParser
from ..utils import AUCTION_STATE

request_white_list = {81}
responce_white_list = {95}
events_white_list = {}

order_type = {
    'offer': 'sell',
    'request': 'buy'
}

update_funcs = {
    81: AUCTION_STATE.update_filters_equal
}

def on_event(op_code, params):
    dump_packet(op_code, params, 'events')
    if op_code and op_code in events_white_list:
        pass
        # dump_packet(op_code, params, 'events')
# сделай так чтобы обработка рыночных данных шла через scaner.py
def on_request(op_code, params):
    dump_packet(op_code, params, 'request')
    if op_code and op_code in request_white_list:
        if func := update_funcs.get(op_code):
            func(params)
        # dump_packet(op_code, params, 'request')

def on_response(op_code, rturn_code, debug_msg, params):
    dump_packet(op_code, params, 'responce')
    if op_code and op_code in responce_white_list:
        if func := update_funcs.get(op_code):
            func(params)
        # dump_packet(op_code, params, 'responce')

def dump_packet(op_code, params, type_):
    with open(f'op_data/{type_}/{op_code}', 'w', encoding='utf-8') as f:
        json.dump(params, f, indent=4, ensure_ascii=False)

def on_encrypted(op_code: int, params: list):
    AUCTION_STATE.update_prices(params)

parser = PhotonParser(
    on_request=on_request,
    on_response=on_response,
    on_event=on_event,
    on_encrypted=on_encrypted,
)

def packet_processor(packet):
    try:
        if not packet.haslayer(scapy.all.UDP):
            return
        udp_layer = packet[scapy.all.UDP]
        sport = int(udp_layer.sport)
        dport = int(udp_layer.dport)

        if sport == 5056 or dport == 5056:
            payload = bytes(udp_layer.payload)
            if payload:
                parser.receive_packet(payload)
    except Exception as e:
        print("⚠ Ошибка обработки пакета:", e)


# def start_sniffing(iface):
#     print('старт прослушки')
#     while True:
#         try:
#             scapy.all.sniff(iface=iface, filter="udp", prn=packet_processor)
#         except KeyboardInterrupt:
#             raise
#         except Exception as e:
#             with open('sniff_crash.log', 'a', encoding='utf-8') as f:
#                 import traceback; f.write(traceback.format_exc() + '\n')
#             print('⚠ захват упал:', e, '- перезапуск через 3 с')
#             time.sleep(3)


def start_sniffing(iface):
    print('старт прослушки')
    scapy.all.sniff(iface=iface, filter="udp and port 5056", prn=packet_processor)


if __name__ == "__main__":
    start_sniffing()
