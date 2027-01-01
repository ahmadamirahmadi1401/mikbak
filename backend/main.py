import asyncio, os, secrets, hashlib, hmac, re, uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import httpx
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, Request, Response, Depends
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import create_engine, String, Integer, Boolean, Text, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DATABASE_URL = os.environ['DATABASE_URL']
ADMIN_PASSWORD = os.environ['ADMIN_PASSWORD']
if len(ADMIN_PASSWORD) < 16: raise RuntimeError('ADMIN_PASSWORD must be at least 16 characters')
fernet = Fernet(os.environ['ENCRYPTION_KEY'].encode())
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
Session = sessionmaker(engine, expire_on_commit=False)
class Base(DeclarativeBase): pass
class Device(Base):
    __tablename__ = 'devices'
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    host: Mapped[str] = mapped_column(String(255))
    protocol: Mapped[str] = mapped_column(String(5), default='https')
    username: Mapped[str] = mapped_column(String(100))
    password: Mapped[str] = mapped_column(Text)
    backup_password: Mapped[str] = mapped_column(Text)
    time: Mapped[str] = mapped_column(String(5))
    timezone: Mapped[str] = mapped_column(String(100))
    retention: Mapped[int] = mapped_column(Integer, default=7)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_slot: Mapped[str | None] = mapped_column(String(32), nullable=True)
class History(Base):
    __tablename__ = 'history'
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(Integer)
    device_name: Mapped[str] = mapped_column(String(100))
    timestamp: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(20))
    message: Mapped[str] = mapped_column(Text)
class DeviceIn(BaseModel):
    name: str = Field(min_length=1,max_length=100)
    host: str = Field(min_length=1,max_length=255)
    protocol: str = 'https'
    @field_validator('protocol')
    @classmethod
    def valid_protocol(cls, v):
        if v not in ('http', 'https'): raise ValueError('Invalid protocol')
        return v
    username: str = Field(min_length=1,max_length=100)
    password: str = Field(min_length=1,max_length=256)
    backup_password: str = Field(min_length=12,max_length=128)
    time: str
    timezone: str = 'Asia/Tehran'
    retention: int = Field(default=7,ge=1,le=100)
    enabled: bool = True
    @field_validator('host')
    @classmethod
    def valid_host(cls, v):
        if not re.fullmatch(r'[A-Za-z0-9.:-]+',v): raise ValueError('Invalid host')
        return v
    @field_validator('time')
    @classmethod
    def valid_time(cls,v):
        if not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',v): raise ValueError('Invalid time')
        return v
    @field_validator('timezone')
    @classmethod
    def valid_zone(cls,v):
        try: ZoneInfo(v)
        except ZoneInfoNotFoundError: raise ValueError('Invalid time zone')
        return v
class DeviceUpdate(DeviceIn):
    password: str | None = Field(default=None, min_length=1, max_length=256)
    backup_password: str | None = Field(default=None, min_length=12, max_length=128)

sessions = {}
locks = set()
def require(request: Request):
    token = request.cookies.get('session','')
    if token not in sessions or sessions[token] < datetime.now(timezone.utc).timestamp(): raise HTTPException(401,'Unauthorized')
    if request.method not in ('GET','HEAD'):
        origin=request.headers.get('origin')
        if not origin or origin != os.environ['APP_ORIGIN'].rstrip('/'): raise HTTPException(403,'Invalid origin')
def view(d): return {k:getattr(d,k) for k in ('id','name','host','protocol','username','time','timezone','retention','enabled')}
async def run_backup(device_id):
    if device_id in locks: return
    locks.add(device_id)
    try:
        with Session() as db:
            d=db.get(Device,device_id)
            if not d: return
            name=d.name
            try:
                # RouterOS scripts only receive generated file names and an escaped secret.
                secret=fernet.decrypt(d.backup_password.encode()).decode()
                if not re.fullmatch(r'[A-Za-z0-9_-]{12,128}',secret): raise ValueError('Backup password must contain only letters, numbers, underscore or hyphen')
                prefix='mikbak-'+str(d.id)+'-'+datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')+'-'+uuid.uuid4().hex[:8]
                async with httpx.AsyncClient(base_url=d.protocol+'://'+d.host+'/rest',auth=(d.username,fernet.decrypt(d.password.encode()).decode()),verify=os.environ.get('ROUTER_CA_FILE',True),timeout=60,trust_env=False) as client:
                    async def execute(script):
                        r=await client.post('/execute',json={'script':script,'as-string':''}); r.raise_for_status()
                        output=r.json().get('ret','')
                        if re.search(r'not enough permissions|failed to|\berror\b', output, re.I): raise RuntimeError('Router rejected backup or export; check permissions')
                        return r
                    await execute('/system backup save name="'+prefix+'" password="'+secret+'"')
                    await execute('/export file="'+prefix+'"')
                    r=await client.get('/file'); r.raise_for_status(); files=r.json()
                    # Delete only complete sets bearing this device's exact generated prefix.
                    pattern=re.compile(r'^mikbak-'+str(d.id)+r'-\d{14}-[0-9a-f]{8}\.(backup|rsc)$')
                    sets={}
                    for f in files:
                        n=f.get('name',''); m=pattern.fullmatch(n)
                        if m: sets.setdefault(n.rsplit('.',1)[0],{})[m.group(1)]=f.get('.id')
                    complete=sorted((k for k,v in sets.items() if set(v)=={'backup','rsc'} and all(v.values())),reverse=True)
                    if prefix not in complete: raise RuntimeError('New backup set is incomplete')
                    for old in [k for k in complete if k != prefix][max(0,d.retention-1):]:
                        for ext in ('backup','rsc'):
                            ident=sets[old][ext]
                            if ident:
                                result=await client.request('DELETE','/file/'+ident); result.raise_for_status()
                status='success'; message='Backup and export created on router'
            except Exception as exc:
                status='error'; message=('Router rejected backup or export; check permissions' if isinstance(exc, RuntimeError) and str(exc)=='Router rejected backup or export; check permissions' else type(exc).__name__ + ': backup operation failed; check router connectivity, certificate, permissions and storage')
            db.add(History(device_id=device_id,device_name=name,timestamp=datetime.now(timezone.utc).isoformat(),status=status,message=message)); db.commit()
    finally: locks.discard(device_id)
def due_devices(now):
    due=[]
    with Session() as db:
        for d in db.scalars(select(Device).where(Device.enabled==True)):
            local=now.astimezone(ZoneInfo(d.timezone)); slot=local.strftime('%Y-%m-%d %H:%M')
            if local.strftime('%H:%M')==d.time and d.last_slot != slot:
                d.last_slot=slot
                due.append(d.id)
        db.commit()
    return due

async def scheduler():
    while True:
        for device_id in due_devices(datetime.now(timezone.utc)):
            asyncio.create_task(run_backup(device_id))
        await asyncio.sleep(15)
@asynccontextmanager
async def lifespan(app):
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        if 'protocol' not in [c['name'] for c in __import__('sqlalchemy').inspect(conn).get_columns('devices')]:
            conn.execute(text("ALTER TABLE devices ADD COLUMN protocol VARCHAR(5) NOT NULL DEFAULT 'https'"))
    task=asyncio.create_task(scheduler())
    yield
    task.cancel()
app=FastAPI(lifespan=lifespan)
class Login(BaseModel): password:str
@app.post('/api/login')
def login(body:Login,response:Response,request:Request):
    if request.headers.get('origin') != os.environ['APP_ORIGIN'].rstrip('/'): raise HTTPException(403,'Invalid origin')
    if not hmac.compare_digest(body.password.encode(),ADMIN_PASSWORD.encode()): raise HTTPException(401,'Unauthorized')
    token=secrets.token_urlsafe(32); sessions[token]=datetime.now(timezone.utc).timestamp()+8*3600
    response.set_cookie('session',token,httponly=True,secure=os.environ.get('COOKIE_SECURE','true')=='true',samesite='strict',max_age=28800,path='/')
    return {'ok':True}
@app.post('/api/logout',dependencies=[Depends(require)])
def logout(request:Request,response:Response):
    sessions.pop(request.cookies.get('session'),None); response.delete_cookie('session'); return {'ok':True}
@app.get('/api/devices',dependencies=[Depends(require)])
def devices():
    with Session() as db: return [view(d) for d in db.scalars(select(Device).order_by(Device.id))]
@app.post('/api/devices',dependencies=[Depends(require)])
def create_device(body:DeviceIn):
    data=body.model_dump()
    if not re.fullmatch(r'[A-Za-z0-9_-]{12,128}',data['backup_password']): raise HTTPException(422,'Invalid backup password')
    for key in ('password','backup_password'): data[key]=fernet.encrypt(data[key].encode()).decode()
    with Session() as db:
        d=Device(**data); db.add(d); db.commit(); return view(d)
@app.put('/api/devices/{device_id}',dependencies=[Depends(require)])
def update_device(device_id:int, body:DeviceUpdate):
    data=body.model_dump()
    if data['backup_password'] is not None and not re.fullmatch(r'[A-Za-z0-9_-]{12,128}',data['backup_password']):
        raise HTTPException(422,'Invalid backup password')
    with Session() as db:
        d=db.get(Device,device_id)
        if not d: raise HTTPException(404)
        if device_id in locks: raise HTTPException(409,'Backup in progress')
        for key,value in data.items():
            if key in ('password','backup_password'):
                if value is None: continue
                value=fernet.encrypt(value.encode()).decode()
            setattr(d,key,value)
        db.commit()
        return view(d)
@app.delete('/api/devices/{device_id}',dependencies=[Depends(require)])
def delete_device(device_id:int):
    with Session() as db:
        d=db.get(Device,device_id)
        if not d: raise HTTPException(404)
        if device_id in locks: raise HTTPException(409,'Backup in progress')
        db.delete(d); db.commit(); return {'ok':True}
@app.post('/api/devices/{device_id}/run',dependencies=[Depends(require)])
async def manual(device_id:int):
    with Session() as db:
        if not db.get(Device,device_id): raise HTTPException(404)
    if device_id in locks: raise HTTPException(409,'Backup in progress')
    asyncio.create_task(run_backup(device_id)); return {'ok':True}
@app.get('/api/history',dependencies=[Depends(require)])
def history():
    with Session() as db: return [{'id':h.id,'device_name':h.device_name,'timestamp':h.timestamp,'status':h.status,'message':h.message} for h in db.scalars(select(History).order_by(History.id.desc()).limit(200))]



@app.post('/api/devices/{device_id}/test',dependencies=[Depends(require)])
async def test_connection(device_id:int):
    with Session() as db:
        d=db.get(Device,device_id)
        if not d: raise HTTPException(404)
        try:
            async with httpx.AsyncClient(base_url=d.protocol+'://'+d.host+'/rest',auth=(d.username,fernet.decrypt(d.password.encode()).decode()),verify=os.environ.get('ROUTER_CA_FILE',True),timeout=10,trust_env=False) as client:
                response=await client.get('/system/resource')
                response.raise_for_status()
            return {'ok':True, 'message':'اتصال و احراز هویت موفق بود؛ مجوز پشتیبان‌گیری جداگانه بررسی نشده است.'}
        except httpx.HTTPStatusError as exc:
            return {'ok':False, 'message':f'روتر خطای HTTP {exc.response.status_code} برگرداند؛ نام کاربری، رمز و مجوز خواندن را بررسی کنید.'}
        except Exception:
            return {'ok':False, 'message':'اتصال برقرار نشد؛ آدرس، پورت، شبکه و گواهی HTTPS را بررسی کنید.'}
