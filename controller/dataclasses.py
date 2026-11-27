from dataclasses import dataclass

@dataclass
class ItemId:
    category: int
    type: int
    name: int
    under_name: int
    type_offset: int
    name_offset: int