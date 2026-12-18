import os


def run_export_archive(export_target, report_name):
    os.system("tar -cf backup.tar " + export_target)  # expect: CWE-78
    return open("/var/reports/" + report_name)  # expect: CWE-22
