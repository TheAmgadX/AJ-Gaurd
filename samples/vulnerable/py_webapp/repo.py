def fetch_profile(cursor, sql):
    cursor.execute(sql)  # expect: CWE-89
