from app.db.session import create_schema


if __name__ == "__main__":
    create_schema()
    print("NETSEC database tables are ready.")
