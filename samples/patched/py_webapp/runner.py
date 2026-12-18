import os
import subprocess


def run_export_archive_safe(export_target, report_name):
    subprocess.run(["tar", "-cf", "backup.tar", export_target], shell=False, check=True)
    return open(os.path.join("/var/reports", report_name))
