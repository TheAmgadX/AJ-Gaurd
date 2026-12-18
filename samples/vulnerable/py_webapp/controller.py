from service import process_user_action


def handle_profile_action(uid, export_target, report_name, cursor):
    process_user_action(uid, export_target, report_name, cursor)
