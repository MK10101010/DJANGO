from pynput import keyboard

# This is a simple keystroke counter that counts the number of keystrokes made by the user.

keystroke_count = 0

def on_press(key):
    global keystroke_count
    keystroke_count += 1
    # Print the current keystroke count and key pressed to console
    print(f"Keystrokes: {keystroke_count}") 

    try:
        print(f"Key pressed: {key.char} | Count: {keystroke_count}")
    except AttributeError:
        print(f"Special key pressed: {key} | Count: {keystroke_count}")

    # Write the keystroke and count to a file
    with open("keystroke_count.txt", "a") as f:
        f.write(f"Key pressed: {key} | Total Count: {keystroke_count}\n")

def on_release(key):
    if key == keyboard.Key.esc:
        print(f"\nRecording finished. Total keystrokes: {keystroke_count}")
        # Stop listener
        return False