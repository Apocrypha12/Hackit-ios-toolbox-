#!/bin/bash

#This program is free software: you can redistribute it and/or modify
#it under the terms of the GNU General Public License as published by
#the Free Software Foundation, either version 3 of the License, or
#(at your option) any later version.

#This program is distributed in the hope that it will be useful,
#but WITHOUT ANY WARRANTY; without even the implied warranty of
#MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#GNU General Public License for more details.

#You should have received a copy of the GNU General Public License
#along with this program.  If not, see <https://www.gnu.org/licenses/>.


#COLOURS
RED="\033[1;31m"
GREEN="\033[1;32m"
YELLOW="\033[1;33m"
CYAN="\033[0;36m"
NC="\e[0m"

export TERMINFO=/usr/share/terminfo


###########################
#ROOT PRIVILEGES
###########################

if [[ $EUID -ne 0 ]]; then
      echo -e "$RED You don't have root privileges, execute the script as root.$NC"
      exit 1
fi

clear


###########################
# Functions
###########################

# Continue or Exit
function continueOrExit() {
      echo ""
      read -p "Complete! Back To Menu? [ Y / n ] : "  CHECK
      if [[ "$CHECK" = "Y" || "$CHECK" = "y" || "$CHECK" = "Yes" || "$CHECK" = "yes" || "$CHECK" = "YES" ]]; then
            bash hacktivation.sh
      else
            echo -e "$RED Program Exit ...$NC"
            exit 1
      fi
}

###########################
#MENU
###########################

echo -e "$GREEN"

echo " **********************************************************************"
echo " ********************** iOS Hacktivation Toolkit **********************"
echo -e " **********************************************************************$NC"
echo -e " [+]$GREEN    This software is maintained by Codesecure codesecure.org$NC    [+]"

ActivationState=$(ideviceinfo 2>/dev/null | grep ActivationState: | awk '{print $NF}')
DeviceName=$(ideviceinfo 2>/dev/null | grep DeviceName | awk '{print $NF}')
UniqueDeviceID=$(ideviceinfo 2>/dev/null | grep UniqueDeviceID | awk '{print $NF}')
SerialNumber=$(ideviceinfo 2>/dev/null | grep -w SerialNumber | awk '{print $NF}')
ProductType=$(ideviceinfo 2>/dev/null | grep ProductType | awk '{print $NF}')
ProductVersion=$(ideviceinfo 2>/dev/null | grep ProductVersion | awk '{print $NF}')

if test -n "$ActivationState"; then
      echo ' ----------------------------------------------------------------------'
      echo -e "$GREEN Serial Number : $SerialNumber $NC$GREEN Device : $ProductType $NC$GREEN Firmware : $ProductVersion $NC"
      echo ' ----------------------------------------------------------------------'
else
      irec_out=$(irecovery -q 2>/dev/null)
      if test -n "$irec_out"; then
            dfu_mode=$(echo "$irec_out" | grep "^MODE:" | cut -d: -f2 | xargs)
            dfu_prod=$(echo "$irec_out" | grep "^PRODUCT:" | cut -d: -f2 | xargs)
            dfu_name=$(echo "$irec_out" | grep "^NAME:" | cut -d: -f2 | xargs)
            dfu_ecid=$(echo "$irec_out" | grep "^ECID:" | cut -d: -f2 | xargs)
            echo ' ----------------------------------------------------------------------'
            echo -e "$YELLOW Status : Mode [$dfu_mode] $NC$GREEN Device : $dfu_prod ($dfu_name) $NC$GREEN ECID : $dfu_ecid $NC"
            echo ' ----------------------------------------------------------------------'
      else
            echo ' ----------------------------------------------------------------------'
            echo -e "$RED			CANNOT CONNECT TO DEVICE$NC           "
            echo ' ----------------------------------------------------------------------'
      fi
fi

echo -e "$YELLOW Select an option from the menu : $NC"
echo ' ----------------------------------------------------------------------'	
echo -e "$CYAN 1 : Complete Installation$NC"
echo -e "$CYAN 2 : Factory Reset (Restore iDevice)$NC"
echo -e "$CYAN 3 : Jailbreak (checkra1n)$NC"
echo -e "$CYAN 4 : Tethered Bypass iOS 13.0 > [PATCHED MOBILEACTIVATIOND]$NC"
echo -e "$CYAN 5 : Tethered Bypass iOS 12.4.7 > [PATCHED MOBILEACTIVATIOND]$NC"
echo -e "$CYAN 6 : SSH Shell$NC"
echo -e "$CYAN 0 : Exit$NC"
echo ' ----------------------------------------------------------------------'
read -p " Choose >  " ch

###########################
#INSTALL
###########################

if [ $ch = 1 ]; then

if [ ! -f /etc/apt/sources.list.d/checkra1n.list ]; then
    echo "deb https://assets.checkra.in/debian /" | sudo tee /etc/apt/sources.list.d/checkra1n.list
fi
if command -v apt-key >/dev/null 2>&1; then
    apt-key adv --fetch-keys https://assets.checkra.in/debian/archive.key 2>/dev/null || true
fi
apt update
apt install -y python2 python3 libtool-bin libcurl4-openssl-dev libplist-dev libzip-dev openssl libssl-dev libimobiledevice-dev libusb-1.0-0-dev libreadline-dev build-essential git make autoconf automake libxml2-dev libtool pkg-config sshpass checkinstall libusbmuxd-dev libusbmuxd-tools usbmuxd ideviceinstaller idevicerestore

[ -d "libirecovery" ] || git clone 'https://github.com/libimobiledevice/libirecovery'
[ -d "libideviceactivation" ] || git clone 'https://github.com/libimobiledevice/libideviceactivation.git'
[ -d "idevicerestore" ] || git clone 'https://github.com/libimobiledevice/idevicerestore'
[ -d "usbmuxd" ] || git clone 'https://github.com/libimobiledevice/usbmuxd'
[ -d "libimobiledevice" ] || git clone 'https://github.com/libimobiledevice/libimobiledevice'
[ -d "libusbmuxd" ] || git clone 'https://github.com/libimobiledevice/libusbmuxd'
[ -d "libplist" ] || git clone 'https://github.com/libimobiledevice/libplist'
[ -d "iphonessh" ] || git clone 'https://github.com/rcg4u/iphonessh.git'

sudo ldconfig
continueOrExit

###########################
#RESTORE
###########################

elif [ $ch = 2 ]; then

idevicerestore -e -l
continueOrExit

###########################
#CHECKRA1N
###########################

elif [ $ch = 3 ]; then

echo -e "$YELLOW[*] Temporarily pausing usbmuxd to prevent USB contention during exploit...$NC"
systemctl stop usbmuxd >/dev/null 2>&1 || pkill -9 usbmuxd >/dev/null 2>&1
TERM=xterm checkra1n -c -v
systemctl start usbmuxd >/dev/null 2>&1 || true
continueOrExit

###########################
#IOS 13 > MOBILEACTIVATIOND
###########################

elif [ $ch = 4 ]; then

bypass_scripts/mobileactivationd_13_x/./run.sh
continueOrExit

###########################
#IOS 12.4.7 > MOBILEACTIVATIOND
###########################

elif [ $ch = 5 ]; then

bypass_scripts/mobileactivationd_12_4_7/./run.sh
continueOrExit

###########################
#SSH SHELL
###########################
elif [ $ch = 6 ]; then

echo ""
rm ~/.ssh/known_hosts >/dev/null 2>&1
pgrep -f 'tcprelay.py' | xargs kill >/dev/null 2>&1
(python2 iphonessh/python-client/tcprelay.py -t 44:2222 2>/dev/null || python iphonessh/python-client/tcprelay.py -t 44:2222) >/dev/null 2>&1 &
sleep 2
sshpass -p 'alpine' ssh -o StrictHostKeyChecking=no root@localhost -p 2222 mount -o rw,union,update /
sshpass -p 'alpine' ssh -o StrictHostKeyChecking=no root@localhost -p 2222
pgrep -f 'tcprelay.py' | xargs kill >/dev/null 2>&1
continueOrExit

elif [ $ch == 0 ]; then
      echo -e "$RED Program Exit ...$NC"
      exit 1
else
      echo "Option not found. Exiting"
fi
