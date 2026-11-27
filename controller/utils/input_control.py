import pyautogui
from PIL import Image

def hold(x: int, y: int):
    pyautogui.dragTo(x, y, duration=0.5)

def mouse_input(x: int, y: int):
    pyautogui.click(x, y)

def move_to(x: int, y: int):
    pyautogui.moveTo(x, y)

def make_area_screenshot(x1, y1, x2, y2, img_name):
    screenshot = pyautogui.screenshot(region=(x1, y1, x2 - x1, y2 - y1))
    screenshot.save(img_name)

def read_text_from_area(x1, y1, x2, y2, img_name: str = 'screens/selected_area.png'):
    make_area_screenshot(x1, y1, x2, y2, img_name)
    return 'text'

def get_pixel_color(x, y, img_name: str = 'screens/selected_area.png'):
    x1, x2 = x - 1, x + 2
    y1, y2 = y - 1, y + 2
    make_area_screenshot(x1, y1, x2, y2, img_name)
    img = Image.open(img_name)
    color = img.getpixel((1, 1))
    return color