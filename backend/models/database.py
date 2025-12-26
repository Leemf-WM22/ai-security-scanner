from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import MongoClient
from config import get_settings
from typing import Optional

settings = get_settings()


class Database:
    """MongoDB database connection manager"""
    
    client: Optional[AsyncIOMotorClient] = None
    db = None
    
    @classmethod
    async def connect_db(cls):
        """Connect to MongoDB"""
        cls.client = AsyncIOMotorClient(settings.mongodb_url)
        cls.db = cls.client[settings.mongodb_db_name]
        print(f"Connected to MongoDB: {settings.mongodb_db_name}")
    
    @classmethod
    async def close_db(cls):
        """Close MongoDB connection"""
        if cls.client:
            cls.client.close()
            print("MongoDB connection closed")
    
    @classmethod
    def get_database(cls):
        """Get database instance"""
        return cls.db


# Collection names
SCANS_COLLECTION = "scans"
VULNERABILITIES_COLLECTION = "vulnerabilities"
REPORTS_COLLECTION = "reports"


async def get_scans_collection():
    """Get scans collection"""
    db = Database.get_database()
    return db[SCANS_COLLECTION]


async def get_vulnerabilities_collection():
    """Get vulnerabilities collection"""
    db = Database.get_database()
    return db[VULNERABILITIES_COLLECTION]


async def get_reports_collection():
    """Get reports collection"""
    db = Database.get_database()
    return db[REPORTS_COLLECTION]
