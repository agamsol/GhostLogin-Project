#!/bin/bash
# Find and explore services exposed to the network and try accessing them

# ---
# 01 User Input and Validation
# ✅ 1.1 Ask the user for an IP range or subnet to scan.
# ✅ 1.2 Check that the range is written correctly.
# --

function logger {
    # Log messages prefixed by date and print to stdout
    # Params:
    #   -d     - Do not print the log to stdout
    #   --init - Initiate the logger function resetting the filenames
    # Examples:
    #     logger [--init] [-d] <message>

    local parts=()
    local arg

    for arg in "$@"; do
        [[ "$arg" == "-d" || "$arg" == "--init" ]] && continue
        parts+=("$arg")
    done

    message="${parts[*]}"

    if [[ "$1" == "--init" ]]; then

        # Future: Add an option to take old latest file and rename it to the date it was created in.

        message="Initiating logger function at ${BASH_SOURCE[0]}"
        > logs/latest.log

    fi

    mkdir -p logs

    printf '[%s] %b\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$message" >> logs/latest.log

    if [[ "$message" != *"-d"* ]]; then
        printf '%b\n' "$message"
    fi

}

function validate_ip_range {
    # Validate the given IP Address and CIDR
    # Params:
    #   $1 - IP Address + CIDR
    # Examples:
    #     0-255.0-255.0-255.0-255/0-32
    #     192.168.1.0/24
    # Returns:
    #     Status code of whether the regex was found or not
    #     0 - Valid Regex
    #     1 - Invalid Regex

    octet_regex='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    cidr_regex='([0-9]|1[0-9]|2[0-9]|3[0-2])'

    valid_regex="^(${octet_regex}\.${octet_regex}\.${octet_regex}\.${octet_regex}/$cidr_regex)$"

    echo "$1" | grep -Eq "$valid_regex"

    return $? # Return the status code from grep
}

function decide_worker {
    # Decide what tool is better for the task based on CIDR
    # Params:
    #   $1 - IP Address + CIDR (matches the validate_ip_range)
    # Returns:
    #     Status code of whether to use masscan or nmap
    #     0 - Using nmap (default)
    #     1 - Using Masscan

    parsed_cidr_int=$(echo "$1" | cut -d '/' -f 2)

    if [[ $parsed_cidr_int -ge 0 && $parsed_cidr_int -le 23 ]]; then

        return 1

    fi

    return 0
}

# ---
# 02 Scanning for SSH Services
# ✅ 2.1 Scan the validated IP range for hosts that are running SSH.
# ✅ 2.2 Collect and list every IP address with an active SSH service
# --

function bulk_scan_services {

    scan_tool=$1
    hosts_recorded=()

    if [[ $scan_tool -eq 0 ]]; then

        logger "Launching Nmap Scan . . ."

        scan_results=$(sudo nmap -p 22 $ip_range -oG - | grep 'open' | awk '{print $2}')
        # example output nmap:
        #Host: 192.168.1.194 ()  Ports: 22/open/tcp//ssh///

    else

        logger "Launching Masscan Scan . . ."

        scan_results=$(sudo masscan -p 22 --range $ip_range --wait | grep 'Discovered open' | awk '{print $6}')
        # example output masscan:
        #Starting msscan 1.3.2 (http://bit.ly/14GZzcT) at 2026-12-14 08:59:02 GMT
        #Initiating SYN Stealth Scan
        #Scanning 256 hosts [1 port/host]
        #Discovered open port 22/tcp on 192.168.1.191

    fi

    while IFS= read -r entry; do

            echo "Host $entry has SSH Service open."
            hosts_recorded+=("$entry")

        done <<< "$scan_results"

    hosts_scan_completed=$(printf "%s, " "${hosts_recorded[@]}")
    hosts_scan_completed="${hosts_scan_completed%, }"

    logger "SSH is enabled and accessible on the following hosts: ${hosts_scan_completed}" -d

}

logger '--init'

while true; do
    # Ask for a valid IP and CIDR until it matches the pattern

    echo '''
    ________               __     __                _
   / ____/ /_  ____  _____/ /_   / /   ____  ____ _(_)___
  / / __/ __ \/ __ \/ ___/ __/  / /   / __ \/ __ `/ / __ \
 / /_/ / / / / /_/ (__  ) /_   / /___/ /_/ / /_/ / / / / /
 \____/_/ /_/\____/____/\__/  /_____/\____/\__, /_/_/ /_/
                                         /____/
                Welcome to GhostLogin!

    Examples:
    - 192.168.1.50/32 - Scan a single device (192.168.1.50)
    - 192.168.1.0/24  - Scan a standard local network (192.168.1.0 - 192.168.1.255, 256 IPs)
    - 192.168.0.0/16  - Scan a large network (192.168.0.0 - 192.168.255.255, 65,536 IPs)
    - 10.0.0.0/8      - Scan an enterprise network (10.0.0.0 - 10.255.255.255, 16.7M IPs — slow)
    '''
    # read -p 'Enter an IP range --> ' ip_range
    ip_range='192.168.1.1/24'

    validate_ip_range $ip_range

    if [ $? == 0 ]; then
        break
    fi

    echo "The entry provided is invalid, Please look at the examples..."
    sleep 3
    clear

done

tool_chosen=$(decide_worker $ip_range)

echo $tool_chosenss
bulk_scan_services $tool_chosen

