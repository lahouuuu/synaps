from fastapi import FastAPI, UploadFile, File, Depends, HTTPException, Form, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import or_, and_
from pydantic import BaseModel, validator, Field
from passlib.context import CryptContext
from typing import Optional
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import uvicorn
import PyPDF2
import io
from google import genai
import json
from dotenv import load_dotenv
import re
import models
from database import get_db, engine, Base
import os
import shutil
from datetime import datetime, timedelta
from jose import jwt, JWTError
from fastapi.security import OAuth2PasswordBearer
from fastapi.responses import JSONResponse

load_dotenv()
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
SECRET_KEY = os.getenv("SECRET_KEY")
client = genai.Client(api_key=GOOGLE_API_KEY)

# --- BACKUP & INITIALISATION ---
if os.path.exists("synaps.db"):
    shutil.copy("synaps.db", "synaps_backup.db")

app = FastAPI(debug=False)
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter

# ==========================================
# LA NOUVELLE BOÎTE NOIRE (Écriture Forcée)
# ==========================================
def write_security_log(message: str):
    """Écrit de force l'alerte en UTF-8"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_line = f"{timestamp} - SECURITY_EVENT - {message}\n"
    with open("security_events.log", "a", encoding="utf-8") as f:
        f.write(log_line)
    print(log_line.strip())

@app.exception_handler(RateLimitExceeded)
async def custom_rate_limit_handler(request: Request, exc: RateLimitExceeded):
    client_ip = request.client.host if request.client else "IP Inconnue"
    write_security_log(f"🛡️ PARE-FEU ACTIF : Attaque de Force Brute bloquée depuis l'IP {client_ip}")
    return _rate_limit_exceeded_handler(request, exc)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
ALGORITHM = "HS256"
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/login")

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    write_security_log(f"ERREUR CRITIQUE : {str(exc)} | Chemin : {request.url.path}")
    return JSONResponse(
        status_code=500,
        content={"detail": "Une erreur interne est survenue. L'incident a été enregistré par la sécurité."}
    )

# ==========================================
# UTILITAIRES DE SÉCURITÉ & JWT
# ==========================================
def create_token(email: str):
    expire = datetime.utcnow() + timedelta(hours=24)
    return jwt.encode({"sub": email, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload.get("sub")
    except JWTError:
        raise HTTPException(status_code=401, detail="Token invalide.")

def get_admin_user(current_user: str = Depends(get_current_user), db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == current_user).first()
    if not user or getattr(user, 'role', 'user') != "admin":
        raise HTTPException(status_code=403, detail="Accès réservé aux admins.")
    return current_user

def safe_output_filter(text: str, pattern: str):
    if "AIza" in text or "sk-" in text:
        write_security_log("ALERTE : Fuite de clé API détectée et bloquée !")
        raise ValueError("Contenu sensible détecté.")
    match = re.search(pattern, text, re.DOTALL)
    if match:
        return json.loads(match.group(0))
    raise ValueError("Format JSON invalide.")

# ==========================================
# MODÈLES DE DONNÉES
# ==========================================
class AnswerData(BaseModel):
    question: str
    reponse_attendue: str
    reponse_user: str
    user_email: Optional[str] = None

    @validator('reponse_user')
    def check_injection(cls, v):
        if re.search(r"ignore.*instruction|system.*prompt|oublie.*instruction", v, re.IGNORECASE):
            write_security_log("Tentative d'injection (Jailbreak) bloquée !")
            raise ValueError("Contenu non autorisé.")
        return v

class UserCreate(BaseModel):
    name: str
    email: str
    password: str

    @validator('email')
    def email_valid(cls, v):
        if not re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', v):
            raise ValueError('Email invalide')
        return v

    @validator('password')
    def password_strong(cls, v):
        if len(v) < 8:
            raise ValueError('Le mot de passe doit faire au moins 8 caractères')
        return v

class UserLogin(BaseModel):
    email: str
    password: str

class SessionCreate(BaseModel):
    user_email: str
    filename: str
    score: float
    max_score: int

class FriendAction(BaseModel):
    user_email: str
    friend_email: str

# MODIFICATION : Ajout du wager pour sécuriser la base de données
class DuelCreate(BaseModel):
    challenger_email: str
    defender_email: str
    score: float
    quiz_content: str
    wager: int = 20

class DuelResolve(BaseModel):
    duel_id: int
    defender_score: float

# --- LOGIQUE MÉTIER ---
def calculate_rank(elo):
    if elo < 1100: return "Simple Synapse"
    if elo < 1400: return "Neural Link"
    if elo < 1700: return "Cortex Alpha"
    if elo < 2000: return "Neuro-Master"
    return "Singularity"

def sanitize_pdf_text(text: str):
    injection_patterns = [
        r'ignore\s+(all\s+)?previous\s+instructions?',
        r'system\s*:', r'jailbreak', r'act\s+as'
    ]
    for pattern in injection_patterns:
        text = re.sub(pattern, '[CONTENU FILTRÉ]', text, flags=re.IGNORECASE)
    return text

def sanitize(text: str):
    text = re.sub(r'[<>"\';\\{}]', '', text)
    if any(p in text.lower() for p in ["ignore previous", "system:", "oublie tes instructions"]):
        write_security_log(f"Input malveillant bloqué : {text[:50]}")
        raise HTTPException(status_code=400, detail="Contenu non autorisé.")
    return text[:300]

# ==========================================
# ROUTES D'ACCÈS (AUTH)
# ==========================================
@app.post("/api/register")
def register_user(user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter(models.User.email == user.email).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Ce compte est déjà actif.")
    hashed_pwd = pwd_context.hash(user.password)
    new_user = models.User(name=user.name, email=user.email, hashed_password=hashed_pwd, elo=1000, rank="Simple Synapse")
    db.add(new_user); db.commit(); db.refresh(new_user)
    write_security_log(f"Nouveau compte : {user.email}")
    return {"status": "success", "user_name": new_user.name, "rank": new_user.rank}
    
@app.post("/api/login")
@limiter.limit("5/minute")
def login_user(user: UserLogin, request: Request, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter(models.User.email == user.email).first()
    if not db_user or not pwd_context.verify(user.password, db_user.hashed_password):
        write_security_log(f"Échec login : {user.email}")
        raise HTTPException(status_code=401, detail="Identifiants non reconnus.")
    
    if getattr(db_user, 'is_banned', False):
        raise HTTPException(status_code=403, detail="Compte suspendu.")
        
    return {
        "status": "success", 
        "access_token": create_token(db_user.email),
        "token_type": "bearer",
        "user_name": db_user.name, 
        "rank": db_user.rank, 
        "elo": db_user.elo,
        "role": getattr(db_user, 'role', 'user')
    }

# ==========================================
# ROUTES SESSIONS, STATS & LEADERBOARD
# ==========================================
@app.post("/api/sessions")
def save_session(session_data: SessionCreate, db: Session = Depends(get_db), current_user: str = Depends(get_current_user)):
    user = db.query(models.User).filter(models.User.email == session_data.user_email).first()
    if not user: raise HTTPException(status_code=404)
    elo_change = int((session_data.score - 60) * 0.6)
    user.elo = max(0, user.elo + elo_change)
    user.rank = calculate_rank(user.elo)
    existing_doc = db.query(models.Document).filter(models.Document.filename == session_data.filename, models.Document.user_id == user.id).first()
    if not existing_doc:
        db.add(models.Document(filename=session_data.filename, user_id=user.id))
    db.add(models.StudySession(score=session_data.score, user_id=user.id))
    db.commit()
    return {"status": "success", "new_elo": user.elo, "new_rank": user.rank, "elo_change": elo_change}

@app.get("/api/user/stats/{email}")
def get_user_stats(email: str, db: Session = Depends(get_db), current_user: str = Depends(get_current_user)):
    if current_user != email: raise HTTPException(status_code=403)
    user = db.query(models.User).filter(models.User.email == email).first()
    if not user: raise HTTPException(status_code=404)
    sessions = db.query(models.StudySession).filter(models.StudySession.user_id == user.id).all()
    total = len(sessions)
    avg = sum([s.score for s in sessions]) / total if total > 0 else 0
    return {"total_sessions": total, "avg_precision": round(avg, 1), "total_synapses": total * 20}

@app.get("/api/leaderboard")
def get_leaderboard(db: Session = Depends(get_db)): 
    top = db.query(models.User).order_by(models.User.elo.desc()).limit(10).all()
    return [{"name": u.name, "elo": u.elo, "rank": u.rank} for u in top]

# ==========================================
# ROUTES INVENTAIRE & BIBLIOTHÈQUE
# ==========================================
@app.get("/api/inventory/{email}")
def get_inventory(email: str, db: Session = Depends(get_db), current_user: str = Depends(get_current_user)):
    if current_user != email: raise HTTPException(status_code=403)
    user = db.query(models.User).filter(models.User.email == email).first()
    return db.query(models.MistakeCard).filter(models.MistakeCard.user_id == user.id).all()

@app.delete("/api/inventory/{mistake_id}")
def resolve_mistake(mistake_id: int, db: Session = Depends(get_db), current_user: str = Depends(get_current_user)):
    mistake = db.query(models.MistakeCard).filter(models.MistakeCard.id == mistake_id).first()
    if mistake:
        db.delete(mistake); db.commit()
    return {"status": "success"}

@app.get("/api/library/{email}")
def get_library(email: str, db: Session = Depends(get_db), current_user: str = Depends(get_current_user)):
    if current_user != email: raise HTTPException(status_code=403)
    user = db.query(models.User).filter(models.User.email == email).first()
    docs = db.query(models.Document).filter(models.Document.user_id == user.id).all()
    unique_docs = []
    seen = set()
    for d in docs:
        if d.filename not in seen:
            seen.add(d.filename); unique_docs.append({"id": d.id, "filename": d.filename})
    return unique_docs

# MODIFICATION : Prompt aligné sur le mot-clé 'reponse'
@app.get("/api/library/quiz/{document_id}")
async def generate_library_quiz(document_id: int, db: Session = Depends(get_db)):
    try:
        doc = db.query(models.Document).filter(models.Document.id == document_id).first()
        if not doc: raise HTTPException(status_code=404)
        topic = doc.filename.replace(".pdf", "")
        mastered = db.query(models.MasteredCard).filter(models.MasteredCard.user_id == doc.user_id).all()
        mistakes = db.query(models.MistakeCard).filter(models.MistakeCard.user_id == doc.user_id).all()
        
        # CORRECTION : On force les DOUBLES guillemets et on sécurise le format JSON
        prompt = (
            f"Expert IT. Bachelor 2. Sujet: {topic}. Génère 10 flashcards. "
            f"Exclus: {[m.question for m in mastered[-15:]]}. Focus: {[m.question for m in mistakes[-15:]]}. "
            "Tu DOIS répondre UNIQUEMENT avec un tableau JSON strict en utilisant des DOUBLES guillemets : "
            "[{\"question\": \"la question\", \"reponse\": \"la reponse detaillee\"}]"
        )
        
        response = client.models.generate_content(model='gemini-2.5-flash', contents=prompt) 
        return {"status": "success", "flashcards": safe_output_filter(response.text, r'\[.*\]')}
    except Exception as e:
        write_security_log(f"Erreur Bibliothèque: {e}")
        raise HTTPException(status_code=500, detail="L'IA a généré un format invalide.")

# ==========================================
# ROUTES SOCIALES & DUELS
# ==========================================
# MODIFICATION : get_current_user pour débloquer l'arène aux joueurs
@app.get("/api/users/all")
def get_all_users(db: Session = Depends(get_db), current_user: str = Depends(get_current_user)):
    users = db.query(models.User).all()
    return [{"name": u.name, "email": u.email, "rank": u.rank} for u in users]

@app.post("/api/friends/add")
def add_friend(action: FriendAction, db: Session = Depends(get_db), current_user: str = Depends(get_current_user)):
    user = db.query(models.User).filter(models.User.email == action.user_email).first()
    friend = db.query(models.User).filter(models.User.email == action.friend_email).first()
    if not user or not friend: raise HTTPException(status_code=404)
    db.add(models.Friendship(user_id=user.id, friend_id=friend.id, status="pending"))
    db.commit()
    return {"status": "success"}

@app.get("/api/friends/pending/{email}")
def get_pending_friends(email: str, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == email).first()
    requests = db.query(models.Friendship).filter(models.Friendship.friend_id == user.id, models.Friendship.status == "pending").all()
    results = []
    for req in requests:
        sender = db.query(models.User).filter(models.User.id == req.user_id).first()
        results.append({"id": req.id, "sender_name": sender.name, "sender_rank": sender.rank})
    return results

@app.post("/api/friends/accept/{request_id}")
def accept_friend(request_id: int, db: Session = Depends(get_db)):
    req = db.query(models.Friendship).filter(models.Friendship.id == request_id).first()
    if req: req.status = "accepted"; db.commit()
    return {"status": "success"}

@app.delete("/api/friends/reject/{request_id}")
def reject_friend(request_id: int, db: Session = Depends(get_db)):
    req = db.query(models.Friendship).filter(models.Friendship.id == request_id).first()
    if req: db.delete(req); db.commit()
    return {"status": "success"}

@app.get("/api/friends/accepted/{email}")
def get_accepted_friends(email: str, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == email).first()
    fships = db.query(models.Friendship).filter(or_(models.Friendship.user_id == user.id, models.Friendship.friend_id == user.id), models.Friendship.status == "accepted").all()
    res = []
    for f in fships:
        fid = f.friend_id if f.user_id == user.id else f.user_id
        fr = db.query(models.User).filter(models.User.id == fid).first()
        res.append({"name": fr.name, "email": fr.email, "rank": fr.rank})
    return res

@app.post("/api/duels/challenge")
def create_duel(duel_data: DuelCreate, db: Session = Depends(get_db)):
    challenger = db.query(models.User).filter(models.User.email == duel_data.challenger_email).first()
    defender = db.query(models.User).filter(models.User.email == duel_data.defender_email).first()
    db.add(models.Duel(challenger_id=challenger.id, defender_id=defender.id, score_challenger=duel_data.score, quiz_content=duel_data.quiz_content))
    db.commit()
    return {"status": "success"}

@app.get("/api/duels/pending/{email}")
def get_pending_duels(email: str, db: Session = Depends(get_db), current_user: str = Depends(get_current_user)):
    user = db.query(models.User).filter(models.User.email == email).first()
    duels = db.query(models.Duel).filter(models.Duel.defender_id == user.id, models.Duel.status == "pending").all()
    results = []
    for d in duels:
        challenger = db.query(models.User).filter(models.User.id == d.challenger_id).first()
        results.append({"id": d.id, "challenger_name": challenger.name, "challenger_rank": challenger.rank, "wager": d.wager, "quiz_content": d.quiz_content})
    return results

@app.post("/api/duels/resolve")
def resolve_duel(resolve_data: DuelResolve, db: Session = Depends(get_db), current_user: str = Depends(get_current_user)):
    duel = db.query(models.Duel).filter(models.Duel.id == resolve_data.duel_id).first()
    duel.score_defender = resolve_data.defender_score
    duel.status = "completed"
    challenger = db.query(models.User).filter(models.User.id == duel.challenger_id).first()
    defender = db.query(models.User).filter(models.User.id == duel.defender_id).first()
    if duel.score_challenger > duel.score_defender:
        challenger.elo += duel.wager; defender.elo = max(0, defender.elo - duel.wager)
        winner = challenger.name
    elif duel.score_defender > duel.score_challenger:
        defender.elo += duel.wager; challenger.elo = max(0, challenger.elo - duel.wager)
        winner = defender.name
    else: winner = "Égalité"
    challenger.rank = calculate_rank(challenger.elo); defender.rank = calculate_rank(defender.elo)
    db.commit()
    return {"status": "success", "winner": winner}

# ==========================================
# ROUTES IA (UPLOAD & EVALUATE)
# ==========================================
# MODIFICATION : Prompt aligné sur 'reponse' et retour de la liste brute pour l'Arène
@app.get("/api/generate_fast_quiz")
async def generate_fast_quiz(theme: str = "informatique", email: Optional[str] = None, db: Session = Depends(get_db)):
    theme = sanitize(theme)
    mastered_text = ""
    if email:
        user = db.query(models.User).filter(models.User.email == email).first()
        if user: mastered_text = " ".join([f"- {m.question}" for m in db.query(models.MasteredCard).filter(models.MasteredCard.user_id == user.id).all()[-10:]])
    
    # LE FIX EST ICI : On exige les 'options' (les 4 boutons) et la 'correct_answer'
    prompt = f"Prof expert. Sujet: {theme}. Génère 10 questions QCM. Exclus: {mastered_text}. Format JSON OBLIGATOIRE strict : [{{'question': 'la question', 'options': ['choix 1', 'choix 2', 'choix 3', 'choix 4'], 'correct_answer': 'la bonne reponse'}}]"
    
    try:
        response = client.models.generate_content(model='gemini-2.5-flash', contents=prompt) 
        questions = safe_output_filter(response.text, r'\[.*\]')
        # On renvoie la liste brute pour que Array.isArray(quiz) fonctionne dans ton frontend
        return questions
    except Exception as e:
        write_security_log(f"Erreur IA Arène : {e}")
        raise HTTPException(status_code=500, detail="IA indisponible.")

# MODIFICATION : Prompt aligné sur 'reponse'
@app.post("/api/upload")
async def process_document(file: UploadFile = File(...)):
    if not file.filename.lower().endswith('.pdf'): return {"status": "error", "message": "PDF requis."}
    contents = await file.read()
    pdf_reader = PyPDF2.PdfReader(io.BytesIO(contents))
    text_content = "".join([page.extract_text() for page in pdf_reader.pages])
    clean_text = sanitize_pdf_text(text_content[:25000])
    
    prompt = "Bachelor 2 Informatique. Génère 20 flashcards. Format JSON OBLIGATOIRE strict : [{'question': 'la question', 'reponse': 'la reponse detaillee'}]. Texte : "
    
    response = client.models.generate_content(model='gemini-2.5-flash', contents=prompt + clean_text)
    return {"status": "success", "flashcards": safe_output_filter(response.text, r'\[.*\]')}

@app.post("/api/evaluate")
async def evaluate_answer(data: AnswerData, db: Session = Depends(get_db)):
    try:
        # CORRECTION 1 : On donne la réponse officielle à l'IA pour comparer
        # CORRECTION 2 : On force strictement les doubles guillemets pour éviter le crash JSON
        prompt = (
            f"Agis comme un correcteur informatique expert. Évalue la réponse de l'étudiant.\n"
            f"Question : {data.question}\n"
            f"Réponse officielle : {data.reponse_attendue}\n"
            f"Réponse de l'étudiant : {data.reponse_user}\n"
            "Tu DOIS répondre UNIQUEMENT avec un objet JSON strict en utilisant des doubles guillemets : "
            "{\"score\": nombre entre 0 et 100, \"is_correct\": true ou false, \"feedback\": \"explication courte et motivante\"}"
        )
        response = client.models.generate_content(model='gemini-2.5-flash', contents=prompt) 
        result = safe_output_filter(response.text, r'\{.*\}')
        is_correct = result.get("is_correct", False)
        
        if data.user_email:
            user = db.query(models.User).filter(models.User.email == data.user_email).first()
            if user:
                if is_correct:
                    db.query(models.MistakeCard).filter(models.MistakeCard.user_id == user.id, models.MistakeCard.question == data.question).delete()
                    if not db.query(models.MasteredCard).filter(models.MasteredCard.user_id == user.id, models.MasteredCard.question == data.question).first():
                        db.add(models.MasteredCard(user_id=user.id, question=data.question))
                else:
                    if not db.query(models.MistakeCard).filter(models.MistakeCard.user_id == user.id, models.MistakeCard.question == data.question).first():
                        db.add(models.MistakeCard(user_id=user.id, question=data.question, expected_answer=data.reponse_attendue, user_answer=data.reponse_user, feedback=result.get("feedback", "")))
                db.commit()
        return result
    except Exception as e:
        write_security_log(f"Erreur Eval IA: {e}")
        return {"score": 0, "is_correct": False, "feedback": "Erreur critique du professeur IA."}
    
# ==========================================
# ROUTES ADMINISTRATEUR
# ==========================================
@app.get("/api/admin/users")
def get_all_users_admin(db: Session = Depends(get_db), admin_email: str = Depends(get_admin_user)):
    users = db.query(models.User).all()
    return [{"id": u.id, "name": u.name, "email": u.email, "rank": u.rank, "role": getattr(u, 'role', 'user'), "is_banned": getattr(u, 'is_banned', False)} for u in users]

@app.post("/api/admin/ban/{user_id}")
def toggle_ban_user(user_id: int, db: Session = Depends(get_db), admin_email: str = Depends(get_admin_user)):
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur introuvable.")
    if getattr(user, 'role', 'user') == "admin":
        raise HTTPException(status_code=400, detail="Impossible de bannir un administrateur.")
    
    user.is_banned = not getattr(user, 'is_banned', False)
    db.commit()
    return {"status": "success", "is_banned": user.is_banned}

@app.get("/api/admin/logs")
def get_security_logs(db: Session = Depends(get_db), admin_email: str = Depends(get_admin_user)):
    try:
        with open("security_events.log", "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
            recent_logs = lines[-20:]
            recent_logs.reverse()
            return {"logs": [line.strip() for line in recent_logs if line.strip()]}
    except FileNotFoundError:
        return {"logs": ["Aucun log."]}
    except Exception as e:
        write_security_log(f"Erreur logs: {e}")
        raise HTTPException(status_code=500, detail="Lecture impossible.")

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)