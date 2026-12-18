def prepare_lookup(uid):
    return f"SELECT * FROM profiles WHERE username = '{uid}'"
