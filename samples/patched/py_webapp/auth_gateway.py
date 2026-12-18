from controller import handle_profile_action_safe


def api_entry_safe(request, cursor):
    uid = request.args.get("user")
    export_target = request.args.get("target")
    report_name = request.args.get("report")
    handle_profile_action_safe(uid, export_target, report_name, cursor)
