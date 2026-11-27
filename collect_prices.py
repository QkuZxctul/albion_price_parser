from json import dump
from asyncio import run, Event

import threading
from controller import *
from controller.sniffer.photon_decoder import _refresh_keys
from work_wrapper import wrapper


def update_auction_name_id(item_id):
    auction_state.category_id = item_id.category
    auction_state.type_id = f'{item_id.category}_{item_id.type}'
    auction_state.name_id = f'{item_id.category}_{item_id.type}_{item_id.name}'
    print(auction_state)


async def collect_price(item_id):
    await market.set_item_name(item_id)


async def start():
    print('start')
    await market.clear_filters()
    skip_flag = False
    if auction_state.name_id != '0_0_0':
        skip_flag = True
    for item_id in equipment():
        item_id: ItemId
        if skip_flag:
            if f'{item_id.category}_{item_id.type}_{item_id.name}' != auction_state.name_id:
                continue
            skip_flag = False
        update_auction_name_id(item_id)
        await collect_price(item_id)
    print('end')

if __name__ == '__main__':
    _refresh_keys()
    sniff_thread = threading.Thread(target=start_sniffing, daemon=True)
    sniff_thread.start()
    run(wrapper(start))