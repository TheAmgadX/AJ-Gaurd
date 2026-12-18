def fetch_profile_safe(cursor, uid):
    cursor.execute("SELECT * FROM profiles WHERE id = %s", (uid,))
