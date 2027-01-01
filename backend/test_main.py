import os, tempfile, unittest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

path=os.path.join(tempfile.gettempdir(),'mikbak-test-'+os.urandom(8).hex()+'.db')
os.environ.update(DATABASE_URL='sqlite:///'+path.replace('\\','/'),ADMIN_PASSWORD='a-long-test-password',ENCRYPTION_KEY=Fernet.generate_key().decode(),APP_ORIGIN='http://testserver',COOKIE_SECURE='false')
import main

class ApiTest(unittest.TestCase):
    def test_auth_validation_and_encryption(self):
        with TestClient(main.app) as client:
            self.assertEqual(client.get('/api/devices').status_code,401)
            self.assertEqual(client.post('/api/login',json={'password':'wrong'},headers={'origin':'http://testserver'}).status_code,401)
            self.assertEqual(client.post('/api/login',json={'password':os.environ['ADMIN_PASSWORD']},headers={'origin':'http://testserver'}).status_code,200)
            device={'name':'test','host':'router.example','username':'admin','password':'router-secret','backup_password':'backup_password_123','time':'02:00','timezone':'Asia/Tehran','retention':7,'enabled':True}
            self.assertEqual(client.post('/api/devices',json=device).status_code,403)
            self.assertEqual(client.post('/api/devices',json={**device,'timezone':'invalid'},headers={'origin':'http://testserver'}).status_code,422)
            response=client.post('/api/devices',json=device,headers={'origin':'http://testserver'})
            self.assertEqual(response.status_code,200)
            self.assertNotIn('password',response.json())
            with main.Session() as db:
                stored=db.get(main.Device,response.json()['id'])
                self.assertNotIn('router-secret',stored.password)
                self.assertEqual(main.fernet.decrypt(stored.password.encode()).decode(),'router-secret')
            self.assertEqual(len(client.get('/api/devices').json()),1)
            self.assertEqual(client.delete('/api/devices/'+str(response.json()['id']),headers={'origin':'http://testserver'}).status_code,200)

import asyncio
from datetime import datetime, timezone
from unittest.mock import patch

class BehaviorTest(unittest.TestCase):
    def setUp(self):
        main.Base.metadata.create_all(main.engine)
        with main.Session() as db:
            d=main.Device(name='router',host='router.example',username='admin',password=main.fernet.encrypt(b'original').decode(),backup_password=main.fernet.encrypt(b'backup_password_123').decode(),time='12:00',timezone='UTC',retention=1,enabled=True)
            db.add(d); db.commit(); self.id=d.id
    def tearDown(self):
        with main.Session() as db:
            d=db.get(main.Device,self.id)
            if d: db.delete(d); db.commit()
    def test_edit_and_credentials(self):
        with TestClient(main.app) as client:
            h={'origin':'http://testserver'}
            client.post('/api/login',json={'password':os.environ['ADMIN_PASSWORD']},headers=h)
            data={'name':'edited','host':'router.example','username':'admin','time':'15:30','timezone':'Asia/Tehran','retention':4,'enabled':False}
            r=client.put(f'/api/devices/{self.id}',json=data,headers=h)
            self.assertEqual(r.status_code,200); self.assertNotIn('password',r.json())
            with main.Session() as db:
                d=db.get(main.Device,self.id); self.assertEqual(main.fernet.decrypt(d.password.encode()),b'original'); self.assertEqual(d.time,'15:30'); self.assertFalse(d.enabled)
            data.update(password='new-secret',backup_password='new_backup_pass_123')
            self.assertEqual(client.put(f'/api/devices/{self.id}',json=data,headers=h).status_code,200)
            with main.Session() as db:
                d=db.get(main.Device,self.id); self.assertEqual(main.fernet.decrypt(d.password.encode()),b'new-secret'); self.assertEqual(main.fernet.decrypt(d.backup_password.encode()),b'new_backup_pass_123')
            self.assertEqual(client.put(f'/api/devices/{self.id}',json={**data,'backup_password':'bad'},headers=h).status_code,422)
            main.locks.add(self.id)
            try: self.assertEqual(client.put(f'/api/devices/{self.id}',json=data,headers=h).status_code,409)
            finally: main.locks.discard(self.id)
    def test_connection_protocol_and_failure(self):
        class Response:
            def raise_for_status(self): pass
        class Router:
            urls=[]
            def __init__(self, **kwargs): self.urls.append(kwargs['base_url'])
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            async def get(self, path):
                self.assert_path = path
                return Response()
        with TestClient(main.app) as client:
            headers={'origin':'http://testserver'}
            client.post('/api/login',json={'password':os.environ['ADMIN_PASSWORD']},headers=headers)
            with main.Session() as db:
                d=db.get(main.Device,self.id); d.protocol='http'; db.commit()
            with patch.object(main.httpx,'AsyncClient',Router):
                r=client.post(f'/api/devices/{self.id}/test',headers=headers)
                self.assertTrue(r.json()['ok']); self.assertEqual(Router.urls[-1], 'http://router.example/rest')
            with patch.object(main.httpx,'AsyncClient',side_effect=main.httpx.ConnectError('failed')):
                self.assertFalse(client.post(f'/api/devices/{self.id}/test',headers=headers).json()['ok'])

    def test_schedule(self):
        now=datetime(2027,1,1,12,0,tzinfo=timezone.utc)
        self.assertNotIn(self.id,main.due_devices(now.replace(hour=11,minute=59)))
        self.assertIn(self.id,main.due_devices(now)); self.assertNotIn(self.id,main.due_devices(now))
        self.assertNotIn(self.id,main.due_devices(now.replace(minute=1))); self.assertIn(self.id,main.due_devices(now.replace(day=2)))
        with main.Session() as db:
            d=db.get(main.Device,self.id); d.timezone='Asia/Tehran'; d.time='15:30'; d.enabled=True; db.commit()
        self.assertIn(self.id,main.due_devices(now.replace(day=3)))
        with main.Session() as db:
            d=db.get(main.Device,self.id); d.enabled=False; db.commit()
        self.assertNotIn(self.id,main.due_devices(now.replace(day=4)))
    def test_retention(self):
        device_id=self.id
        class Response:
            def __init__(self,data=None): self.data=data
            def raise_for_status(self): pass
            def json(self): return self.data
        class Router:
            deleted=[]; prefix=None; incomplete=False
            def __init__(self,**kwargs): pass
            async def __aenter__(self): return self
            async def __aexit__(self,*args): pass
            async def post(self,path,json):
                if 'backup save' in json['script']: Router.prefix=json['script'].split('name="')[1].split('"')[0]
                return Response({"ret":""})
            async def get(self,path):
                old=f'mikbak-{device_id}-20200101000000-abcdef12'
                files=[{'name':old+'.backup','.id':'old-b'},{'name':old+'.rsc','.id':'old-r'},{'name':'unrelated.backup','.id':'other'},{'name':f'mikbak-{device_id}-20190101000000-abcdef12.backup','.id':'partial'},{'name':Router.prefix+'.backup','.id':'new-b'}]
                if not Router.incomplete: files.append({'name':Router.prefix+'.rsc','.id':'new-r'})
                return Response(files)
            async def request(self,method,path): Router.deleted.append(path); return Response()
        with patch.object(main.httpx,'AsyncClient',Router):
            asyncio.run(main.run_backup(self.id)); self.assertEqual(set(Router.deleted),{'/file/old-b','/file/old-r'})
            Router.deleted=[]; Router.incomplete=True
            asyncio.run(main.run_backup(self.id)); self.assertEqual(Router.deleted,[])
        with main.Session() as db:
            history=list(db.scalars(main.select(main.History).where(main.History.device_id==self.id).order_by(main.History.id)))
            self.assertEqual([h.status for h in history[-2:]],['success','error'])

if __name__=='__main__': unittest.main()
