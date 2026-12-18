from query_builder import prepare_lookup
from repo import fetch_profile
from runner import run_export_archive


def process_user_action(uid, export_target, report_name, cursor):
    sql = prepare_lookup(uid)
    fetch_profile(cursor, sql)
    run_export_archive(export_target, report_name)
