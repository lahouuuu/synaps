import sqlite3

try:
    # On se connecte directement à ta base de données
    conn = sqlite3.connect("synaps.db")
    cursor = conn.cursor()
    
    # 1. On injecte la colonne "role"
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN role VARCHAR DEFAULT 'user'")
        print("✅ SUCCESS : Colonne 'role' ajoutée !")
    except sqlite3.OperationalError:
        print("⚡ INFO : La colonne 'role' existe déjà.")
        
    # 2. On injecte la colonne "is_banned"
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN is_banned BOOLEAN DEFAULT 0")
        print("✅ SUCCESS : Colonne 'is_banned' ajoutée !")
    except sqlite3.OperationalError:
        print("⚡ INFO : La colonne 'is_banned' existe déjà.")

    conn.commit()
    conn.close()
    print("🚀 Base de données mise à jour avec la nouvelle architecture !")
    
except Exception as e:
    print(f"❌ Erreur critique : {e}")