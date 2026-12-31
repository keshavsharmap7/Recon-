import os
import sys
import time 
import getpass
import requests
import argparse
from pathlib import Path
from version import VERSION
from colorama import Fore, Style, init
from platformdirs import user_config_dir


init(autoreset=True)

def banner():
    print(Fore.CYAN + r"""
 ____                      
|  _ \ ___  ___ ___  _ __  
| |_) / _ \/ __/ _ \| '_ \ 
|  _ <  __/ (_| (_) | | | |
|_| \_\___|\___\___/|_| |_|
""")

    print(Fore.GREEN + "       Subdomain Discovery Tool")
    print(Fore.YELLOW + f"              v{VERSION}")
    print()

#-----------------------------------------------------------------------------------------------------
#The VIP block! Without it tool never make a request.
def load_api_key():
    config_dir = Path(user_config_dir("Recon", "kashi"))
    config_dir.mkdir(parents=True, exist_ok=True)

    api_key_file = config_dir / "api_key"                                            

    # Check whether an API key already exists
    if api_key_file.exists():
        api_key = api_key_file.read_text(encoding="utf-8").strip()

        if api_key:
            return api_key

    # Ask for the API key if it doesn't exist
    api_key = getpass.getpass("Enter your VirusTotal API key: ").strip()

    if not api_key:
        raise SystemExit("API key cannot be empty.")

    # Save the API key
    api_key_file.write_text(api_key, encoding="utf-8")

    if os.name != "nt":
        api_key_file.chmod(0o600)

    return api_key

# --------------------------------------------------------------------------------
#Validating the domain name entered by the user
def validate_domain(value):
    value = str(value).strip()

    if value and "." in str(value) and " " not in str(value):
        return value.strip()
    
    raise argparse.ArgumentTypeError(
        f"Please enter a valid domain name. For example, 'example.com' is acceptable."
    )


#-----------------------------------------------------------------------------------
#Taking the command-line arguments for the domain name and output file
parser = argparse.ArgumentParser(
    description="Fetch subdomains for a given domain from VirusTotal API."
)
parser.add_argument(
    "domain", type=validate_domain, help="The domain to fetch subdomains for."
)
parser.add_argument(
    "-o", "--output", help="Output file to save the results (optional).", default=None
)
parser.add_argument(
    "-v", "--version", help="Tell the version of this tool", action="version", version=f"Recon v{VERSION}"
)
parser.add_argument("-t", "--timeout", type=int, help="Timeout for the API request (optional).", default=20)

#This is used to print the colorama
if len(sys.argv) == 1: 
    banner()
    parser.print_help()
    sys.exit(0)

args = parser.parse_args()


#------------------------------------------------------------------------------------
#Making the API request to VirusTotal to fetch subdomains for the given domain
url = (
    f"https://www.virustotal.com/api/v3/domains/{args.domain}/relationships/subdomains"
)

headers = {
    "accept": "application/json",
    "x-apikey": load_api_key(), # Asking for api-key! 
}
#----------------------------------------------------
start  = time.perf_counter() #Starting the timer to calculate the time taken for the process (It start before the API request is made and ends after the results are printed)
#----------------------------------------------------

#--------------------------------------------------------------------------------------
#Making the Request here!
try:
    response = requests.get(url, headers=headers, timeout=args.timeout)
except requests.exceptions.RequestException as e:
    print(f"something went wrong! ({type(e).__name__})")
    exit(1)

# -----------------------------------------------------------------------------------------------------------
count = 0
f = None #To make the file object global So, It can use inside as-well-as outside the loop (block)

#------------------------------------------------------------------------------------------------------------
# The core logic of the tool
if response.ok:
    result = response.json() #Converting the JSON response into a Python dictionary (because JSON is non-native)

    while result:
        for subdomain in result["data"]:
            if args.output:
                f = open(args.output, "a")
                f.write(subdomain["id"] + "\n")
                count += 1
            else:
                count += 1
                print(subdomain["id"])

        #Requesting next page! (Pagination block)
                
        if result["links"].get("next"): #checking if there is next page available or not ??
            next_url = result["links"]["next"] #building the next url that come with previous result
            try:
                response = requests.get(next_url, headers=headers, timeout=args.timeout)
                result = response.json()
            except requests.exceptions.RequestException as e:
                print(f"Error occurred while fetching next page: ({type(e).__name__})")
                break # If any error occured duing fetching the next page! It handle it and break the loop  
        else:
            result = False #If there is no next page. This make the result false and loop end. That throw us 
            #outside this core logic block
else:
    print(f"Error: Received status code {response.status_code} {response.reason} from VirusTotal API.")

#-----------------------------------------------------------------------------------------------
# Getting the milliseconds and seconds taken to complete the process
def gettingtime(starttime, endtime):
    sec, ms = divmod(endtime - starttime, 1)
    ms = int(ms * 1000)
    return f"{int(sec)} seconds and {ms} milliseconds"      

#-----------------------------------------------------------------------------------------------
f and f.close() # We open a file inside a loop so, It open & close again & again So, We open it once and close at end! 
end = time.perf_counter()
print(f"Total subdomains found: {count} in {gettingtime(start, end)}")
