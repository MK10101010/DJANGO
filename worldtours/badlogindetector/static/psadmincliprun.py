import time
import subprocess
import pyautogui
import pyperclip

# 1. Launch PowerShell as Administrator (Triggers UAC prompt)
subprocess.Popen(["powershell", "Start-Process", "powershell", "-Verb", "runAs"])

# 2. Wait for the Admin PowerShell window to open and load
time.sleep(3)

# 3. Click on the PowerShell window area (adjust X and Y coordinates to fit your screen)
# By default, clicking near the center/upper-middle area of a standard startup window
pyautogui.click(x=500, y=500)
time.sleep(0.5)

# 4. Paste the clipboard data and press Enter to run it
# Using standard Ctrl+V shortcut to paste clipboard contents safely
pyautogui.hotkey('ctrl', 'v')
time.sleep(0.2)
pyautogui.press('enter')
