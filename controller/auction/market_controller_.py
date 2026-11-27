from time import time

from ..utils.input_control import *

class Market:
    order_bg_color = (233, 185, 0)
    market_bg_color = (243, 206, 165)
    market_order_bg_color = (233, 185, 0)
    market_bg_color_current_placed_order = (241, 204, 163)

    tier = -1
    enchantment = -1
    quality = -1

    item_id = 0

    current_tab = 'buy_orders'

    def __init__(self, wait_func):
        self.wait_func = wait_func

    async def clear_filters(self):
        mouse_input(1427, 203)
        return time()

    async def set_tier(self, tier: int = 0):
        if tier == self.tier:
            return
        mouse_input(960, 200)
        await self.wait_func(1)

        y = 235 + tier * 34
        mouse_input(960, y)
        self.tier = tier
        await self.wait_func(1)

    async def set_enchantment(self, enchantment: int):
        if enchantment == self.enchantment:
            return
        mouse_input(1150, 200)
        await self.wait_func(1)
        y = 235 + enchantment * 34 + 34
        mouse_input(1150, y)
        self.enchantment = enchantment
        await self.wait_func(1)

    async def set_quality(self, quality: int):
        if quality == self.quality:
            return
        mouse_input(1320, 200)
        await self.wait_func(1)
        y = 235 + quality * 34 + 34
        mouse_input(1320, y)
        self.quality = quality
        await self.wait_func(1)

    async def set_item_name(self, item_id):
        zero_level_y = 235
        level_step = 34
        first_level_y = zero_level_y + level_step
        item_name_y = zero_level_y - level_step
        category_x = 775
        type_x = 945
        name_x = 1115

        mouse_input(category_x, item_name_y)
        await self.wait_func(0.25)
        y1_level = item_id.category * level_step
        y1 = first_level_y + y1_level
        move_to(category_x, y1)
        await self.wait_func(0.25)

        y2_level = item_id.type * level_step + level_step
        y2 = y1 + y2_level
        hold(type_x, y2)
        if item_id.name < 0:
            mouse_input(type_x, y2)
            return 0
        await self.wait_func(0.25)

        y3_level = (item_id.name + item_id.name_offset) * level_step + level_step
        y3 = y2 + y3_level
        hold(name_x, y3)
        mouse_input(name_x, y3)

    async def select_order(self) -> bool:
        if self.have_no_current_order or self.order_selected:
            return False
        mouse_input(1350, 405)
        await self.wait_func(1)
        return True

    async def close_order_window(self):
        if not self.order_selected:
            return
        x, y = 932 + 332 * (not self.order_list_is_opened), 248
        mouse_input(x, y)
        await self.wait_func(1)

    async def cancel_order(self):
        if self.order_selected:
            return False
        if self.current_tab != 'my_orders':
            self.switch_my_orders()
        if self.have_no_current_order:
            return False
        mouse_input(1395, 380)
        await self.wait_func(0.3)
        return True

    async def switch_buy_orders(self):
        if self.order_selected:
            return False
        if self.current_tab == 'buy_orders':
            return True
        mouse_input(1495, 280)
        await self.wait_func(1)
        self.current_tab = 'buy_orders'
        return True

    async def switch_sell(self):
        if self.order_selected:
            return False
        if self.current_tab == 'sell':
            return True
        mouse_input(1495, 385)
        await self.wait_func(1)
        self.current_tab = 'sell'
        return True

    async def switch_place_orders(self):
        if self.is_black_market:
            return False
        mouse_input(1495, 485)
        await self.wait_func(1)
        self.current_tab = 'place_orders'
        return True

    async def switch_my_orders(self) -> bool:
        if self.order_selected:
            return False
        if self.current_tab == 'my_orders':
            return True
        if self.is_black_market:
            mouse_input(1495, 485)
        else:
            mouse_input(1495, 595)
        await self.wait_func(1)
        self.current_tab = 'my_orders'
        return True

    async def change_order(self):
        mouse_input(1305, 380)
        await self.wait_func(1)
