from dataclasses import dataclass
from typing import Generator

from ..utils import AUCTION_STATE
from ..dataclasses import ItemId

def weapons(s_type: int = 0, s_name: int = 0) -> Generator[ItemId, ItemId, ItemId]:
    offests = {
        13: -8,
        14: -8,
        15: -8,
        16: -8,
    }
    for type in range(s_type, 17):
        name_offset = offests.get(type, 0)
        for name in range(s_name, 8):
            yield ItemId(0, type, name, -1, 0, name_offset)

def clothes(s_category: int = 1, s_type: int = 0, s_name: int = 0) -> Generator[ItemId, ItemId, ItemId]:
    for category in range(s_category, 4):
        for type in range(s_type, 3):
            e_name = 9 if type % 2 == 0 else 10
            for name in range(s_name, e_name):
                yield ItemId(category, type, name, -1, 0, 0)

def offhand(s_type: int = 0, s_name: int = 0) -> Generator[ItemId, ItemId, ItemId]:
    for type in range(s_type, 3):
        for name in range(s_name, 6):
            yield ItemId(4, type, name, -1, 0, 0)

def equipment():
    skip_flag = False
    if AUCTION_STATE.item_id != '0_0_0':
        skip_flag = True
    for generator in [weapons, clothes, offhand]:
        for item_id in generator():
            if not skip_flag:
                yield item_id
            if f'{item_id.category}_{item_id.type}_{item_id.name}' != AUCTION_STATE.item_id:
                continue
            skip_flag = False
            