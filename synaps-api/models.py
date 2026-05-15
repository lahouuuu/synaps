from sqlalchemy import Column, Integer, String, Float, ForeignKey, Boolean
from sqlalchemy.orm import relationship
from database import Base

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    elo = Column(Integer, default=1000)
    rank = Column(String, default="Simple Synapse")
    
    # LES COLONNES MANQUANTES SONT LÀ
    role = Column(String, default="user") 
    is_banned = Column(Boolean, default=False) 
    
    documents = relationship("Document", back_populates="owner")
    sessions = relationship("StudySession", back_populates="user")
    mistakes = relationship("MistakeCard", back_populates="user")
    mastered = relationship("MasteredCard", back_populates="user")

class Document(Base):
    __tablename__ = "documents"
    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    
    owner = relationship("User", back_populates="documents")
    sessions = relationship("StudySession", back_populates="document")

class StudySession(Base):
    __tablename__ = "study_sessions"
    id = Column(Integer, primary_key=True, index=True)
    score = Column(Float)
    user_id = Column(Integer, ForeignKey("users.id"))
    document_id = Column(Integer, ForeignKey("documents.id"))
    
    user = relationship("User", back_populates="sessions")
    document = relationship("Document", back_populates="sessions")

class MistakeCard(Base):
    __tablename__ = "mistake_cards"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    question = Column(String)
    expected_answer = Column(String)
    user_answer = Column(String)
    feedback = Column(String)
    
    user = relationship("User", back_populates="mistakes")

class MasteredCard(Base):
    __tablename__ = "mastered_cards"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    question = Column(String)
    
    user = relationship("User", back_populates="mastered")

class Friendship(Base):
    __tablename__ = "friendships"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    friend_id = Column(Integer, ForeignKey("users.id"))
    status = Column(String, default="pending")

class Duel(Base):
    __tablename__ = "duels"
    id = Column(Integer, primary_key=True, index=True)
    challenger_id = Column(Integer, ForeignKey("users.id"))
    defender_id = Column(Integer, ForeignKey("users.id"))
    score_challenger = Column(Float, default=0.0)
    score_defender = Column(Float, nullable=True)
    status = Column(String, default="pending")
    wager = Column(Integer, default=25)
    quiz_content = Column(String)