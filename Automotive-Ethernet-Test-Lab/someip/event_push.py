import threading
import time
from typing import Callable


class EventPushWorker:
    """后台事件推送线程：按周期调用发送回调。"""

    def __init__(self, send_callback: Callable[[], None], interval_sec: float = 1.0):
        """保存发送回调与线程控制参数。"""
        self._send_callback = send_callback
        self._interval_sec = max(0.1, interval_sec)
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        """线程主循环：发送事件、等待间隔、收到停止信号后退出。"""
        print(f"[INFO] Event push worker started, interval={self._interval_sec:.1f}s")
        while not self._stop_event.is_set():
            try:
                self._send_callback()
            except Exception as exc:
                print(f"[ERROR] Event push send failed: {exc}")
            self._stop_event.wait(self._interval_sec)
        print("[INFO] Event push worker stopped")

    def start(self) -> None:
        """启动线程（幂等，多次调用仅首次生效）。"""
        if self._thread.is_alive():
            return
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        """发送停止信号，并在 timeout 内等待线程结束。"""
        self._stop_event.set()
        if self._thread.is_alive():
            self._thread.join(timeout=timeout)
