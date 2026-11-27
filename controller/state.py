from time import time

from .dataclasses import ItemId

class AuctionState:
    def __init__(self):
        self._last_order_book_type = ''
        
        self._last_sell_update = 0
        self._last_buy_update = 0
        self._last_page_update = 0
        self.buy_price = 0
        self.sell_price = 0
        self.buy_item_name = ''
        self.sell_item_name = ''
        self._tier = 0
        self._enchant = 0
        self._quality = 0
        self._category = 0
        self._type = 0
        self._name = 0

    def update_filters_item(self, item_id: ItemId):
        self._category = item_id.category
        self._type = item_id.type
        self._name = item_id.name
        self._last_page_update = time()
        # print(f'name {self._category} {self._type} {self._name} {self._tier} {self._enchant} {self._quality} {self.buy_price} {self.sell_price}')

    def update_filters_equal(self, params):
        tier = params.get(7)
        self._tier = int(tier) if tier else 0
        enchant = params.get(10)
        self._enchant = int(enchant) if str(enchant) != '' else -1
        self._enchant += 1
        quality = params.get(5)
        self._quality = int(quality) if quality else 0

    # def 

    # def old_update_prices(self, params):
    #     try:
    #         first_order = params[0]
    #     except Exception:
    #         if self._last_order_book_type == 'offer': self._last_buy_update = time()
    #         else: self._last_sell_update = time()
    #         return
    #     self._last_order_book_type = first_order['AuctionType']
    #     price = int(first_order.get('UnitPriceSilver') / 10000)
    #     if first_order['AuctionType'] == 'offer':
    #         self.sell_price = price
    #         self.sell_item_name = first_order['ItemTypeId']
    #         self._last_sell_update = time()
    #     else:
    #         self.buy_item_name = first_order['ItemTypeId']
    #         self.buy_price = price
    #         self._last_buy_update = time()

    @property
    def buy_full_loaded(self):
        return self._last_page_update < self._last_buy_update

    @property
    def sell_full_loaded(self):
        return self._last_page_update < self._last_sell_update

    @property
    def item_id(self):
        return f'{self._category}_{self._type}_{self._name}'
    
    @property
    def full_item_id(self):
        return f'{self._category}_{self._type}_{self._name}_{self._tier}_{self._enchant}_{self._quality}'
