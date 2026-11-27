import asyncio
import keyboard

pause_event: asyncio.Event | None = None

async def asl(time):
    global pause_event
    await pause_event.wait()
    await asyncio.sleep(time)


async def wrapper(func):
    task: asyncio.Task | None = None
    loop = asyncio.get_running_loop()
    global pause_event
    pause_event = asyncio.Event()
    def toggle():
        nonlocal task
        if task is not None and not task.done():
            task.cancel()
            print("→ cancel()")
        else:
            pause_event.set()
            task = asyncio.create_task(func())
            print("→ start")

    def toggle_pause():
        nonlocal task
        if task is None or task.done():
            print("→ нечего ставить на паузу")
            return
        if pause_event.is_set():
            pause_event.clear()
            print("→ пауза")
        else:
            pause_event.set()
            print("→ продолжить")

    def on_toggle():
        loop.call_soon_threadsafe(toggle)

    def on_pause():
        loop.call_soon_threadsafe(toggle_pause)

    keyboard.add_hotkey("f8", on_toggle)
    keyboard.add_hotkey("f5", on_pause)
    await asyncio.Event().wait()