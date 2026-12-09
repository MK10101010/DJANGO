import subprocess
import sys

def run_powershell_script(script_path, script_args=[]):
    """
    Executes a PowerShell script and handles its output.
    """
    # -ExecutionPolicy Bypass ensures the script runs even if global policies restrict it
    # -File specifies that we are executing a script file path
    command = [
        "powershell.exe", 
        "-ExecutionPolicy", "Bypass", 
        "-File", script_path
    ] + script_args

    try:
        # Run the command and block until it finishes
        result = subprocess.run(
            command, 
            capture_output=True, 
            text=True, 
            check=True
        )
        
        print("--- PowerShell Script Output ---")
        print(result.stdout)
        return result.returncode

    except subprocess.CalledProcessError as e:
        print(f"Error: PowerShell script failed with exit code {e.returncode}", file=sys.stderr)
        print("--- PowerShell Error Output ---", file=sys.stderr)
        print(e.stderr, file=sys.stderr)
        return e.returncode

if __name__ == "__main__":
    # Replace this with the actual path to your .ps1 file
    my_script = r"C:\path\to\your\script.ps1" 
    
    # Add any arguments your script expects, or leave empty []
    arguments = ["-Param1", "Value1"] 
    
    run_powershell_script(my_script, arguments)
