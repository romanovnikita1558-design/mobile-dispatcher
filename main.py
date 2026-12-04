from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Generator

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from passlib.context import CryptContext
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker
from starlette.middleware.sessions import SessionMiddleware

BASE_DIR = Path(__file__).resolve().parent
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./dispatcher.db")
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-this-secret-before-deployment")

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(160))
    role: Mapped[str] = mapped_column(String(30), index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    active: Mapped[bool] = mapped_column(Boolean, default=True)

class Vehicle(Base):
    __tablename__ = "vehicles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    plate: Mapped[str] = mapped_column(String(20), unique=True, index=True)
    model: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(30), default="В рейсе", index=True)
    location: Mapped[str] = mapped_column(String(160), default="—")
    driver_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    driver: Mapped[User | None] = relationship()

class Trip(Base):
    __tablename__ = "trips"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(30), unique=True, index=True)
    vehicle_id: Mapped[int] = mapped_column(ForeignKey("vehicles.id"))
    driver_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    origin: Mapped[str] = mapped_column(String(160))
    destination: Mapped[str] = mapped_column(String(160))
    planned_arrival: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(30), default="В рейсе")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    margin: Mapped[float] = mapped_column(Float, default=0)
    empty_km: Mapped[int] = mapped_column(Integer, default=0)
    vehicle: Mapped[Vehicle] = relationship()
    driver: Mapped[User] = relationship()

class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    trip_id: Mapped[int | None] = mapped_column(ForeignKey("trips.id"), nullable=True)
    vehicle_id: Mapped[int | None] = mapped_column(ForeignKey("vehicles.id"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(60))
    description: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)

class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vehicle_id: Mapped[int] = mapped_column(ForeignKey("vehicles.id"))
    title: Mapped[str] = mapped_column(String(180))
    priority: Mapped[str] = mapped_column(String(20), default="Средний")
    status: Mapped[str] = mapped_column(String(30), default="Открыт")
    owner: Mapped[str] = mapped_column(String(120), default="Диспетчерская")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    vehicle: Mapped[Vehicle] = relationship()

class Order(Base):
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(30), unique=True)
    origin: Mapped[str] = mapped_column(String(160))
    destination: Mapped[str] = mapped_column(String(160))
    deadline: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    margin: Mapped[float] = mapped_column(Float)
    empty_km: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(30), default="Новая")

Base.metadata.create_all(engine)
app = FastAPI(title="Мобильный диспетчер P131", version="0.1.0")
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY, session_cookie="md_session", same_site="strict", https_only=os.getenv("COOKIE_SECURE", "0") == "1")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

ROLES = {"driver", "dispatcher", "logistician", "commercial", "manager", "admin"}
ROLE_LABELS = {"driver":"Водитель", "dispatcher":"Диспетчер", "logistician":"Логист", "commercial":"Коммерция", "manager":"Руководитель", "admin":"Администратор"}

def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    uid = request.session.get("uid")
    if not uid:
        raise HTTPException(status_code=401, detail="Требуется авторизация")
    user = db.get(User, int(uid))
    if not user or not user.active:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Сессия завершена")
    return user

def require_roles(*roles: str):
    def checker(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Недостаточно прав для этой операции")
        return user
    return checker

def serialize_vehicle(v: Vehicle) -> dict:
    return {"id":v.id,"plate":v.plate,"model":v.model,"status":v.status,"location":v.location,"driver":v.driver.full_name if v.driver else "Не назначен"}

def serialize_trip(t: Trip) -> dict:
    return {"id":t.id,"code":t.code,"vehicle_id":t.vehicle_id,"plate":t.vehicle.plate,"driver":t.driver.full_name,"origin":t.origin,"destination":t.destination,"planned_arrival":t.planned_arrival.isoformat(),"status":t.status,"started_at":t.started_at.isoformat(),"ended_at":t.ended_at.isoformat() if t.ended_at else None,"margin":t.margin,"empty_km":t.empty_km}

def seed_demo() -> None:
    with SessionLocal() as db:
        if db.scalar(select(User).limit(1)):
            return
        users = [
            User(username="driver",full_name="Алексей Воронов",role="driver",password_hash=pwd_context.hash("Demo123!")),
            User(username="dispatcher",full_name="Мария Соколова",role="dispatcher",password_hash=pwd_context.hash("Demo123!")),
            User(username="logistician",full_name="Илья Кузнецов",role="logistician",password_hash=pwd_context.hash("Demo123!")),
            User(username="commercial",full_name="Анна Белова",role="commercial",password_hash=pwd_context.hash("Demo123!")),
            User(username="manager",full_name="Дмитрий Орлов",role="manager",password_hash=pwd_context.hash("Demo123!")),
            User(username="admin",full_name="Администратор системы",role="admin",password_hash=pwd_context.hash("Demo123!")),
        ]
        db.add_all(users); db.flush()
        now = datetime.now(timezone.utc)
        vehicles = [
            Vehicle(plate="А123ВС 799",model="Volvo FH",status="В рейсе",location="Тверь",driver_id=users[0].id),
            Vehicle(plate="М456ОР 977",model="MAN TGX",status="Свободна",location="Химки",driver_id=users[0].id),
            Vehicle(plate="Е789КХ 750",model="КАМАЗ-5490",status="В рейсе",location="Владимир",driver_id=users[0].id),
            Vehicle(plate="Р321ТУ 790",model="Scania R",status="В ремонте",location="Москва",driver_id=users[0].id),
            Vehicle(plate="К654МН 799",model="DAF XF",status="Свободна",location="Подольск",driver_id=users[0].id),
        ]
        db.add_all(vehicles); db.flush()
        trips = [
            Trip(code="РЕЙС-24081",vehicle_id=vehicles[0].id,driver_id=users[0].id,origin="Москва, Склад № 4",destination="Тверь, терминал",planned_arrival=now+timedelta(hours=1,minutes=20),status="В рейсе",started_at=now-timedelta(hours=5),margin=38500,empty_km=42),
            Trip(code="РЕЙС-24082",vehicle_id=vehicles[2].id,driver_id=users[0].id,origin="Москва, Домодедово",destination="Владимир, РЦ",planned_arrival=now+timedelta(hours=2,minutes=10),status="В рейсе",started_at=now-timedelta(hours=3),margin=42700,empty_km=18),
        ]
        db.add_all(trips)
        db.add_all([
            Order(code="ЗАК-9104",origin="Химки",destination="Ярославль",deadline=now+timedelta(hours=7),margin=52000,empty_km=24),
            Order(code="ЗАК-9105",origin="Подольск",destination="Калуга",deadline=now+timedelta(hours=5),margin=31800,empty_km=12),
            Order(code="ЗАК-9106",origin="Тверь",destination="Санкт-Петербург",deadline=now+timedelta(hours=11),margin=68400,empty_km=68),
        ])
        db.add(Incident(vehicle_id=vehicles[2].id,title="Отклонение от планового времени прибытия",priority="Высокий",owner="Мария Соколова"))
        db.add(Event(trip_id=trips[0].id,vehicle_id=vehicles[0].id,event_type="Начало рейса",description="Машина отправилась по маршруту",source="Система",actor_id=users[2].id,created_at=now-timedelta(hours=5)))
        db.add(Event(trip_id=trips[1].id,vehicle_id=vehicles[2].id,event_type="Прибытие на выгрузку",description="Ожидается подтверждение завершения ПРР",source="Водитель",actor_id=users[0].id,created_at=now-timedelta(minutes=32)))
        db.commit()
seed_demo()

@app.get("/", response_class=HTMLResponse)
def index():
    return (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")

@app.post("/api/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username == username))
    if not user or not user.active or not pwd_context.verify(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    request.session.clear(); request.session["uid"] = user.id
    return {"id":user.id,"name":user.full_name,"role":user.role,"role_label":ROLE_LABELS[user.role]}

@app.post("/api/logout")
def logout(request: Request):
    request.session.clear(); return {"ok":True}

@app.get("/api/me")
def me(user: User = Depends(current_user)):
    return {"id":user.id,"name":user.full_name,"role":user.role,"role_label":ROLE_LABELS[user.role]}

@app.get("/api/dashboard")
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_db)):
    vehicle_query = select(Vehicle)
    trip_query = select(Trip).order_by(Trip.started_at.desc())
    event_query = select(Event).order_by(Event.created_at.desc()).limit(8)
    if user.role == "driver":
        vehicle_query = vehicle_query.where(Vehicle.driver_id == user.id)
        trip_query = trip_query.where(Trip.driver_id == user.id)
        event_query = select(Event).where(Event.actor_id == user.id).order_by(Event.created_at.desc()).limit(8)
    vehicles = list(db.scalars(vehicle_query))
    trips = list(db.scalars(trip_query))
    incidents = list(db.scalars(select(Incident).where(Incident.status == "Открыт").order_by(Incident.created_at.desc())))
    events = list(db.scalars(event_query))
    free = sum(v.status == "Свободна" for v in vehicles)
    active = sum(v.status == "В рейсе" for v in vehicles)
    repair = sum(v.status == "В ремонте" for v in vehicles)
    return {"stats":{"total":len(vehicles),"free":free,"active":active,"repair":repair,"incidents":len(incidents),"avg_idle_min":47},"vehicles":[serialize_vehicle(v) for v in vehicles],"trips":[serialize_trip(t) for t in trips],"incidents":[{"id":i.id,"title":i.title,"priority":i.priority,"owner":i.owner,"plate":i.vehicle.plate,"created_at":i.created_at.isoformat()} for i in incidents],"events":[{"id":e.id,"type":e.event_type,"description":e.description,"source":e.source,"created_at":e.created_at.isoformat()} for e in events]}

@app.get("/api/vehicles")
def vehicles(user: User = Depends(current_user), db: Session = Depends(get_db)):
    items = list(db.scalars(select(Vehicle).order_by(Vehicle.plate)))
    if user.role == "driver": items = [v for v in items if v.driver_id == user.id]
    return [serialize_vehicle(v) for v in items]

@app.get("/api/trips")
def trips(user: User = Depends(current_user), db: Session = Depends(get_db)):
    q = select(Trip).order_by(Trip.started_at.desc())
    if user.role == "driver": q = q.where(Trip.driver_id == user.id)
    return [serialize_trip(t) for t in db.scalars(q)]

@app.post("/api/trips/{trip_id}/complete-unloading")
def complete_unloading(trip_id: int, user: User = Depends(require_roles("driver","dispatcher","admin")), db: Session = Depends(get_db)):
    trip = db.get(Trip, trip_id)
    if not trip: raise HTTPException(404,"Рейс не найден")
    if user.role == "driver" and trip.driver_id != user.id: raise HTTPException(403,"Можно менять статус только своего рейса")
    if trip.status == "Свободна": return {"ok":True,"message":"Событие уже зафиксировано"}
    now = datetime.now(timezone.utc)
    trip.status = "Свободна"; trip.ended_at = now; trip.vehicle.status = "Свободна"
    db.add(Event(trip_id=trip.id,vehicle_id=trip.vehicle_id,event_type="Завершение ПРР",description=f"Выгрузка подтверждена. Машина {trip.vehicle.plate} доступна для следующего заказа.",source=ROLE_LABELS[user.role],actor_id=user.id,created_at=now))
    db.commit()
    return {"ok":True,"message":"Статус обновлён. Машина доступна логисту.","vehicle_id":trip.vehicle_id}

@app.post("/api/incidents")
def create_incident(vehicle_id: int = Form(...), title: str = Form(...), priority: str = Form("Средний"), user: User = Depends(require_roles("dispatcher","admin")), db: Session = Depends(get_db)):
    vehicle = db.get(Vehicle, vehicle_id)
    if not vehicle: raise HTTPException(404,"Машина не найдена")
    item = Incident(vehicle_id=vehicle_id,title=title,priority=priority,owner=user.full_name)
    db.add(item); db.add(Event(vehicle_id=vehicle_id,event_type="Инцидент",description=title,source=ROLE_LABELS[user.role],actor_id=user.id)); db.commit()
    return {"ok":True,"id":item.id}

@app.post("/api/incidents/{incident_id}/close")
def close_incident(incident_id: int, user: User = Depends(require_roles("dispatcher","admin")), db: Session = Depends(get_db)):
    item = db.get(Incident,incident_id)
    if not item: raise HTTPException(404,"Инцидент не найден")
    item.status="Закрыт"; db.add(Event(vehicle_id=item.vehicle_id,event_type="Инцидент закрыт",description=item.title,source=ROLE_LABELS[user.role],actor_id=user.id)); db.commit(); return {"ok":True}

@app.get("/api/orders")
def orders(user: User = Depends(require_roles("logistician","commercial","manager","admin")), db: Session = Depends(get_db)):
    return [{"id":o.id,"code":o.code,"origin":o.origin,"destination":o.destination,"deadline":o.deadline.isoformat(),"margin":o.margin,"empty_km":o.empty_km,"status":o.status} for o in db.scalars(select(Order).where(Order.status=="Новая"))]

@app.post("/api/assign")
def assign(vehicle_id: int = Form(...), order_id: int = Form(...), user: User = Depends(require_roles("logistician","admin")), db: Session = Depends(get_db)):
    vehicle=db.get(Vehicle,vehicle_id); order=db.get(Order,order_id)
    if not vehicle or not order: raise HTTPException(404,"Машина или заявка не найдена")
    if vehicle.status != "Свободна": raise HTTPException(409,"Назначать заказ можно только свободной машине")
    if not vehicle.driver_id: raise HTTPException(409,"У машины не назначен водитель")
    now=datetime.now(timezone.utc)
    trip=Trip(code=f"РЕЙС-{datetime.now().strftime('%H%M%S')}-{vehicle.id}",vehicle_id=vehicle.id,driver_id=vehicle.driver_id,origin=order.origin,destination=order.destination,planned_arrival=order.deadline,status="В рейсе",started_at=now,margin=order.margin,empty_km=order.empty_km)
    vehicle.status="В рейсе"; order.status="Назначена"; db.add(trip); db.flush(); db.add(Event(trip_id=trip.id,vehicle_id=vehicle.id,event_type="Назначен следующий заказ",description=f"{order.code}: {order.origin} → {order.destination}",source=ROLE_LABELS[user.role],actor_id=user.id)); db.commit()
    return {"ok":True,"message":f"Заявка {order.code} назначена машине {vehicle.plate}"}

@app.get("/api/events")
def events(user: User = Depends(current_user), db: Session = Depends(get_db)):
    q=select(Event).order_by(Event.created_at.desc()).limit(100)
    if user.role=="driver": q=q.where(Event.actor_id==user.id)
    return [{"id":e.id,"type":e.event_type,"description":e.description,"source":e.source,"created_at":e.created_at.isoformat()} for e in db.scalars(q)]

@app.get("/api/analytics")
def analytics(user: User = Depends(require_roles("manager","admin","logistician")), db: Session = Depends(get_db)):
    trips=list(db.scalars(select(Trip)))
    completed=[t for t in trips if t.ended_at]
    idle=[max(0,(datetime.now(timezone.utc)-((t.ended_at.replace(tzinfo=timezone.utc)) if t.ended_at.tzinfo is None else t.ended_at)).total_seconds()/60) for t in completed if t.ended_at]
    return {"completed":len(completed),"margin":round(sum(t.margin for t in trips)),"empty_km":sum(t.empty_km for t in trips),"avg_idle_min":round(sum(idle)/len(idle)) if idle else 0,"target_idle_reduction":"20–30%","dispatcher_time_target":"1–2 часа в день"}

@app.get("/health")
def health(): return {"status":"ok","service":"mobile-dispatcher-p131"}

@app.get("/api/admin/users")
def users(user: User = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    return [{"id":u.id,"username":u.username,"name":u.full_name,"role":u.role,"active":u.active} for u in db.scalars(select(User))]

@app.post("/api/admin/users")
def create_user(username: str = Form(...), full_name: str = Form(...), role: str = Form(...), password: str = Form(...), user: User = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    if role not in ROLES: raise HTTPException(400,"Неизвестная роль")
    if len(password)<10: raise HTTPException(400,"Пароль должен содержать не менее 10 символов")
    if db.scalar(select(User).where(User.username==username)): raise HTTPException(409,"Логин уже занят")
    item=User(username=username,full_name=full_name,role=role,password_hash=pwd_context.hash(password)); db.add(item); db.commit(); return {"ok":True,"id":item.id}
