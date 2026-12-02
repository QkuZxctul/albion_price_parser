from asyncio import run, sleep
import threading
import os

import keyboard

from controller import Market, equipment, AUCTION_STATE, start_sniffing, refresh_keys

async def main(wait_func = sleep):
    market = Market(wait_func)
    await market.clear_filters()
    await sleep(0.5)

    for item_id in equipment():
        print(item_id)
        await market.set_item_name(item_id)
        AUCTION_STATE.update_filters_item(item_id)
        while not AUCTION_STATE.sell_full_loaded:
            await sleep(0.1)
        print(AUCTION_STATE.sell_item_name, AUCTION_STATE.sell_price, AUCTION_STATE.full_item_id)

def end():
    os._exit(0)

keyboard.add_hotkey("f8", end)

if __name__ == '__main__':
    refresh_keys()
    sniff_thread = threading.Thread(target=start_sniffing, args=['CloudflareWARP'], daemon=True)
    sniff_thread.start()
    # start_sniffing('happ-xray')
    # start_sniffing('CloudflareWARP')
    # input()
    run(main())