"""The step-by-step guide put in every report zip ("Combine All Reports" folder): how to take several accounts'
zips to a workstation and combine them into one report. Plain text with Windows line endings, so Notepad shows it
as written. It is only written when the zip carries the scan data `combine` needs."""
from __future__ import annotations

from pathlib import Path

FILE_NAME = "How to Combine All Reports.txt"
FOLDER = "Combine All Reports"
DOWNLOAD = "https://github.com/adamwzl/cloudsitrep/releases/latest/download/cloudsitrep-portable.zip"
RELEASES = "https://github.com/adamwzl/cloudsitrep/releases"

GUIDE = """\
HOW TO COMBINE ALL REPORTS
==========================

This zip is one account's AWS Situation Report. If you scan several accounts one at a time, you can join
their zips into ONE report that covers every account: one Briefing, and every sheet with an Account column.
Combining is done on your own workstation. It needs no AWS access, no AWS credentials and no administrator
rights.

These reports can hold sensitive information (CUI or internal). Only copy them to a workstation that is
approved to hold them.

You need:
  - the report zip of each account. This one was made by CloudSitrep {version}: scan the others with that
    version too, and combine with it (or a newer one)
  - a Windows or Linux workstation with Python 3.10 or newer
  - about 10 minutes the first time, 1 minute after that


STEP 1 - Collect the zips in one folder
---------------------------------------
1. Download each account's report zip. In AWS CloudShell: Actions > Download file, and paste the full path
   the scan printed at the end (it ends in ".zip").
2. Put all the zips in ONE folder on your workstation. The easiest folder is:
       Windows:  C:\\Users\\<your name>\\cloudsitrep-output
       Linux:    ~/cloudsitrep-output
   (create it if it isn't there). The menu looks in this folder first.
3. Do NOT unzip them. Combine reads the zips as they are.


STEP 2 - Check Python (once)
----------------------------
Windows: open PowerShell (Start menu, type "PowerShell", press Enter) and run:
       py -3 --version
   If it prints "Python 3.10" or newer, go to Step 3.
   If not, install Python WITHOUT administrator rights:
     a. Go to https://www.python.org/downloads/ and download the Windows installer.
     b. Run it. On the first screen, UNTICK "Use admin privileges when installing py.exe".
     c. Click "Install Now". It installs for you only.
     d. Close PowerShell, open it again, and run  py -3 --version  to check.
Linux: run  python3 --version  (3.10 or newer). If it is older, ask your administrator.


STEP 3 - Get CloudSitrep (once; again when there is a new version)
-------------------------------------------------------------------
1. Download:  {download}
   (all versions: {releases})
2. Windows only: right-click the downloaded zip > Properties. If there is an "Unblock" box at the bottom,
   tick it and click OK.
3. Extract it into a folder you own. The zip holds one folder named "cloudsitrep", so:
       Windows:  right-click the zip > Extract All..., enter  C:\\Users\\<your name>\\Documents  and click
                 Extract. You get  C:\\Users\\<your name>\\Documents\\cloudsitrep
       Linux:    unzip cloudsitrep-portable.zip -d ~      (you get ~/cloudsitrep)
   Nothing is installed: everything it needs is in that folder. With a new version, delete the old folder
   first (your reports are elsewhere and are not touched).


STEP 4 - Combine (the easy way: the menu)
-----------------------------------------
1. Open PowerShell (Linux: a terminal) and go to the folder from Step 3:
       Windows:  cd $HOME\\Documents\\cloudsitrep
       Linux:    cd ~/cloudsitrep
2. Start the menu:
       Windows:  .\\run.cmd menu
       Linux:    ./run.sh menu
3. Type 8 (Combine scans) and press Enter.
4. Folder: press Enter to use the folder from Step 1, or type the folder where you put the zips.
5. You see a numbered list of the scans it found. The newest scan of each account is already chosen:
   press Enter to take it, or type the numbers you want (for example 1,3 or 2-4).
6. Name: type a name for the combined report (for example "All accounts") or press Enter.
7. Check the summary and press Enter (Y) to combine.
8. When it finishes it prints where the combined zip is. It is in the output folder from Step 1, named
   "<name> - AWS Situation Report - <date>.zip". Open it and start with the Briefing.


STEP 5 - Lists across every account (optional)
----------------------------------------------
Right after combining, the menu asks "Drill down into the combined data now?". Press Enter (Y), then pick
a sheet and filter it. Examples:
  - every EC2 instance in every account: pick "EC2 Instances"
  - the POA&M for EC2 instances only: pick "POA&M", then filter Asset Type = EC2 Instance
You can come back to this later: menu choice 6 (Export / drill-down) uses the last combined data.

The same from the command line (Windows shown; on Linux use ./run.sh instead of .\\run.cmd):
       .\\run.cmd export -s ec2_instances
       .\\run.cmd export -s poam --where "Asset Type=EC2 Instance"


WITHOUT THE MENU (one command)
------------------------------
       .\\run.cmd combine "C:\\path\\account-A.zip" "C:\\path\\account-B.zip" -n "All accounts"
Put each zip's full path in quotes. Linux: ./run.sh combine ~/path/account-A.zip ~/path/account-B.zip


IF SOMETHING GOES WRONG
-----------------------
"needs Python 3.10 or newer"         Python is missing or too old: see Step 2.
"... has no scan data" or "older"    That zip was made by an older version. Scan that account again with
                                    this version of CloudSitrep, then combine the new zip.
"... is in both ... and ..."        Two zips of the same account: choose only one of them (the newest).
"can't combine aws and aws-us-gov"  Commercial and GovCloud reports can't be joined: combine each separately.
"different markings"                The reports have different handling banners: the menu asks which one to
                                    use (command line: add --marking "CUI" or the marking you need).
"Not usable" in the menu list       Same as "has no scan data".
Windows blocks run.cmd              Unblock the downloaded zip (Step 3, item 2) and extract it again.

More help: the HOW-TO guide in the CloudSitrep folder (docs\\HOW-TO.md), section
"Several accounts without the member role: combine".
"""


def guide_text(version: str) -> str:
    return GUIDE.format(version=version, download=DOWNLOAD, releases=RELEASES)


def write_guide(directory: Path) -> Path:
    """Write the guide into `directory` (the zip's staging folder) and return its path."""
    from . import version_label
    path = Path(directory) / FILE_NAME
    with open(path, "w", encoding="utf-8", newline="\r\n") as fh:
        fh.write(guide_text(version_label()))
    return path
