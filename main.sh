#!/bin/bash
# Find and explore services exposed to the network and try accessing them

# ---
# 01 User Input and Validation
# 1.1 Ask the user for an IP range or subnet to scan.
# 1.2 Check that the range is written correctly.
# --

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

    echo "$1" | grep -E "$valid_regex" >/dev/null

    return $?
}

while true; do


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
    read -p 'Enter an IP range --> ' ip_range

    validate_ip_range $ip_range

    if [ $? == 0 ]; then
        break
    fi

done

echo "it worked"