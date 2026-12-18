from controller import handle_profile_action


def api_entry(request, cursor):
    uid = request.args.get("user")
    export_target = request.args.get("target")
    report_name = request.args.get("report")
    handle_profile_action(uid, export_target, report_name, cursor)
