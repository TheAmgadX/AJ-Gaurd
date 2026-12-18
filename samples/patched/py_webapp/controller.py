from service import process_user_action_safe


def handle_profile_action_safe(uid, export_target, report_name, cursor):
    process_user_action_safe(uid, export_target, report_name, cursor)
