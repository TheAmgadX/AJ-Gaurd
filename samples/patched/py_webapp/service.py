import os
import shlex
from query_builder import prepare_lookup_safe
from repo import fetch_profile_safe
from runner import run_export_archive_safe


def process_user_action_safe(uid, export_target, report_name, cursor):
    clean_uid = prepare_lookup_safe(uid)
    fetch_profile_safe(cursor, clean_uid)
    run_export_archive_safe(shlex.quote(export_target), os.path.basename(report_name))
