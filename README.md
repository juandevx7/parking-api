# parking-api — API REST Segura de Estacionamento (Projeto Final)

Evolução da API do TDE com uma camada de segurança baseada no **OWASP API Security Top 10**. As mesmas rotas do estacionamento passam a ter autenticação JWT, perfis de acesso (admin e operador), proteção por dono do registro (BOLA), limite de tentativas de login, CORS restrito, segredos em variáveis de ambiente, logs de auditoria e publicação em HTTPS com Nginx Proxy Manager.

Disciplina: Arquitetura Orientada a Serviços — Prof. Rafael Cunha — Centro Universitário Santa Terezinha (CEST)

## Integrantes

- João Pedro Figueiredo Pinheiro
- Juan Alcântara Santos
- Luis Guilherme Rocha Ribeiro

## Tema

**5. Estacionamento:** veículos e registros de entrada e saída. O recurso principal é `/records` (tickets de estacionamento).

- **Operador** (`user`): funcionário da guarita. Registra entradas, consulta e dá baixa **somente nos registros que ele mesmo criou**.
- **Administrador** (`admin`): gerente. Vê os registros de todos os operadores e é **o único que pode excluir** registros.

Regras de negócio: placa no padrão `ABC1234` ou `ABC1D23`; entrada automática no horário de Brasília; saída via `PATCH` cobrando R$ 10,00 por hora iniciada (mínimo 1 h); não é possível dar baixa duas vezes.

## Requisitos atendidos e risco OWASP mitigado

| # | Requisito | Como foi implementado | OWASP API Top 10 |
|---|---|---|---|
| 1 | Rotas do TDE | GET, POST, PATCH e DELETE em `/records`; correção do erro 500 ao enviar campo `null` no PATCH e validação do formato da placa | — |
| 2 | Senhas com hash | `bcrypt` com salt (`app/auth.py`); o banco guarda só `hashed_password` | API2 — Broken Authentication |
| 3 | `POST /login` com JWT | Token assinado (HS256) com expiração (`exp`); rotas protegidas exigem `Authorization: Bearer` e devolvem **401** se o token estiver ausente, inválido ou expirado | API2 — Broken Authentication |
| 4 | Perfis admin/usuário | Só `admin` executa `DELETE /records/{id}` e `GET /users`; os demais recebem **403** | API5 — Broken Function Level Authorization |
| 5 | Autorização por objeto | Cada registro guarda o `owner_id`; operador só lista, consulta e altera os próprios registros (**403** nos de outro operador) | API1 — Broken Object Level Authorization (BOLA) |

### Requisitos opcionais implementados

| Opcional | Como foi implementado | OWASP API Top 10 |
|---|---|---|
| Validação e exposição de dados | Limites nos modelos Pydantic; `response_model` sem senha, hash ou campos internos (`owner_id` não é devolvido); o cadastro ignora o campo `role` (ninguém se cadastra como admin) | API3 — Broken Object Property Level Authorization |
| Limite de tentativas de login | Após **5 logins errados em 60 s** o IP recebe **429 Too Many Requests**; também há limite geral de 60 requisições/min por IP | API4 — Unrestricted Resource Consumption |
| CORS restrito | `CORSMiddleware` só com as origens de `CORS_ORIGINS`; a API recusa iniciar se houver `*` | API8 — Security Misconfiguration |
| Segredos fora do código | Chave JWT e senhas só no `.env` (fora do Git); o repositório traz apenas `.env.example`; a API recusa iniciar com chave JWT fraca | API8 — Security Misconfiguration |
| HTTPS | Docker Compose com a API sem porta pública, acessível apenas pelo Nginx Proxy Manager com certificado TLS | API8 — Security Misconfiguration |
| Erros e logs | Erros inesperados devolvem mensagem genérica, sem stack trace; logins, falhas de login, 401, 403 e 429 são gravados em `logs/security.log` | API8 / API2 |

Cabeçalhos de segurança enviados em todas as respostas: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security` e `Cache-Control: no-store`.

## Usuários de teste

Criados automaticamente na primeira inicialização, com as senhas definidas no `.env` (valores do `.env.example`):

| Usuário | Senha | Perfil | Pode fazer |
|---|---|---|---|
| `admin` | `Admin@123` | admin | Tudo, inclusive excluir e ver registros de todos |
| `operador1` | `Oper1@123` | user | CRUD sem DELETE, só nos próprios registros |
| `operador2` | `Oper2@123` | user | CRUD sem DELETE, só nos próprios registros (usado para testar BOLA) |

Novos usuários podem ser cadastrados em `POST /users`. Eles sempre recebem o perfil `user`.

## Como executar

### 1. Configurar o `.env` (obrigatório em todas as opções)

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Cole a chave gerada em `JWT_SECRET=` dentro do `.env`. A API não inicia com a chave de exemplo.

### 2a. Docker em modo local — `http://localhost:8000`

Modo mais simples para testar e demonstrar, sem HTTPS:

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
```

Swagger: **http://localhost:8000/docs**. Use o botão **Authorize** com usuário e senha da tabela acima.

### 2b. Python local (sem Docker)

Funciona com Python 3.12, 3.13 e 3.14.

```bash
python -m venv venv
source venv/bin/activate          # no Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

### 2c. HTTPS com Nginx Proxy Manager

Neste modo a porta 8000 **não** fica exposta: o único caminho até a API é o proxy, em HTTPS.

1. Suba os containers:
   ```bash
   docker compose up -d --build
   ```
2. Faça o nome `api.parking.test` apontar para a própria máquina. No Linux, edite `/etc/hosts`; no Windows, `C:\Windows\System32\drivers\etc\hosts`. Adicione a linha:
   ```
   127.0.0.1 api.parking.test
   ```
   Use um nome com ponto. O Nginx Proxy Manager costuma rejeitar o TLS para `localhost` puro (erro `ERR_SSL_UNRECOGNIZED_NAME_ALERT`).
3. Gere um certificado autoassinado:
   ```bash
   mkdir -p certs
   openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
     -keyout certs/parking.key -out certs/parking.crt \
     -subj "/CN=api.parking.test" -addext "subjectAltName=DNS:api.parking.test"
   ```
4. Acesse o painel em **http://localhost:81** e crie ou entre com a conta de administrador do painel.
5. Em **SSL Certificates → Add SSL Certificate → Custom**, envie `certs/parking.key` (Certificate Key) e `certs/parking.crt` (Certificate).
6. Em **Hosts → Proxy Hosts → Add Proxy Host**:
   - Details:
     - Domain Names: `api.parking.test`
     - Scheme: `http`
     - Forward Hostname: `parking-api`
     - Forward Port: `8000`
   - SSL: selecione o certificado criado e marque **Force SSL**.
7. Abra **https://api.parking.test/docs**. O navegador vai avisar que o certificado é autoassinado, o que é esperado em ambiente de teste. Aceite para continuar. No curl, use `-k`.

## Rotas

| Método | Rota | Autenticação | Descrição |
|---|---|---|---|
| POST | `/users` | pública | Cadastra um operador (perfil `user`) — 201 / 409 / 422 |
| POST | `/login` | pública | Recebe `username` e `password` (form) e devolve o JWT — 200 / 401 / 429 |
| GET | `/users/me` | token | Dados do usuário logado |
| GET | `/users` | **admin** | Lista os usuários |
| GET | `/records` | token | Lista registros (admin: todos; operador: só os dele). Filtros `?license_plate=` e `?active=` |
| GET | `/records/{id}` | token + dono | Consulta um registro — 200 / 403 / 404 |
| POST | `/records` | token | Registra entrada; o dono é o usuário do token — 201 / 422 |
| PATCH | `/records/{id}` | token + dono | Altera campos ou registra a saída — 200 / 400 / 403 / 404 / 422 |
| DELETE | `/records/{id}` | **admin** | Exclui registro — 204 / 403 / 404 |

## Exemplos com curl

Os exemplos usam o modo local. No modo HTTPS, troque `BASE` e acrescente `-k` aos comandos.

```bash
BASE=http://localhost:8000
# BASE=https://api.parking.test
```

### Cadastro e login

```bash
# Cadastrar um novo operador
curl -i -X POST $BASE/users -H "Content-Type: application/json" \
  -d '{"username": "operador3", "full_name": "Operador Três", "password": "Senha@123"}'

# Login (devolve {"access_token": "...", "token_type": "bearer"})
curl -i -X POST $BASE/login -d "username=operador1&password=Oper1@123"

# Guardar os tokens em variáveis
TOKEN_OP1=$(curl -s -X POST $BASE/login -d "username=operador1&password=Oper1@123" | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
TOKEN_OP2=$(curl -s -X POST $BASE/login -d "username=operador2&password=Oper2@123" | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
TOKEN_ADMIN=$(curl -s -X POST $BASE/login -d "username=admin&password=Admin@123" | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
```

### Rotas do estacionamento

```bash
# Registrar entrada (201)
curl -i -X POST $BASE/records -H "Authorization: Bearer $TOKEN_OP1" \
  -H "Content-Type: application/json" \
  -d '{"license_plate": "ABC1D23", "model": "Chevrolet Onix", "color": "Prata"}'

# Listar e filtrar (200)
curl -i "$BASE/records?active=true" -H "Authorization: Bearer $TOKEN_OP1"
curl -i "$BASE/records?license_plate=ABC1D23" -H "Authorization: Bearer $TOKEN_OP1"

# Consultar por id (200)
curl -i $BASE/records/1 -H "Authorization: Bearer $TOKEN_OP1"

# Registrar saída e calcular valor (200)
curl -i -X PATCH $BASE/records/1 -H "Authorization: Bearer $TOKEN_OP1" \
  -H "Content-Type: application/json" -d '{"exit_time": null}'

# Excluir — somente admin (204)
curl -i -X DELETE $BASE/records/1 -H "Authorization: Bearer $TOKEN_ADMIN"
```

## Roteiro de testes de segurança

O script `tests/roteiro_testes.sh` executa e confere automaticamente os quatro cenários exigidos:

```bash
bash tests/roteiro_testes.sh                                  # modo local
BASE=https://api.parking.test bash tests/roteiro_testes.sh    # modo HTTPS
```

| Cenário | Comando | Esperado |
|---|---|---|
| Acesso sem token | `curl -i $BASE/records` | **401** |
| Usuário sem permissão | `curl -i -X DELETE $BASE/records/1 -H "Authorization: Bearer $TOKEN_OP1"` | **403** |
| Registro de outro usuário (BOLA) | `curl -i $BASE/records/1 -H "Authorization: Bearer $TOKEN_OP2"` (registro criado pelo operador1) | **403** |
| Acesso válido | `curl -i $BASE/records -H "Authorization: Bearer $TOKEN_OP1"` | **200** |
| Excesso de logins (opcional) | 6 logins errados seguidos em `POST /login` | **429** |

Depois do teste de 429, o `/login` daquele IP fica bloqueado por 60 segundos. Espere antes de logar de novo.

Saída esperada do script:

```
== 1. Acesso sem token -> 401 (OWASP API2 - Broken Authentication)
  [OK]    GET /records sem token -> 401 (esperado: 401)
...
== Resultado: 12 passaram, 0 falharam
```

## Logs de auditoria

Os eventos ficam em `logs/security.log` e também aparecem em `docker logs parking-api`:

```
2026-11-22T15:29:11-0300 | WARNING | AUTH_FAILED | ip=172.18.0.3 | username=admin
2026-11-22T15:29:13-0300 | WARNING | HTTP_ACCESS | ip=172.18.0.3 | method=DELETE | path=/records/1 | status=403 | duration_ms=2.65
2026-11-22T15:29:15-0300 | WARNING | LOGIN_BLOCKED | ip=172.18.0.3 | username=operador2
```

## Estrutura do projeto

```
parking-api/
├── app/
│   ├── main.py          # Rotas, CORS e tratamento genérico de erros
│   ├── auth.py          # bcrypt, JWT, require_admin e checagem de dono (BOLA)
│   ├── middleware.py    # Rate limit, limite de login, cabeçalhos e logs de auditoria
│   ├── models.py        # Tabelas e schemas Pydantic (entrada e resposta)
│   ├── service.py       # Regra de negócio: saída e cálculo da tarifa
│   ├── config.py        # Configurações lidas do .env
│   ├── database.py      # SQLite e criação dos usuários de teste
│   └── clock.py         # Horário de Brasília
├── tests/roteiro_testes.sh
├── Dockerfile
├── docker-compose.yml        # API + Nginx Proxy Manager (HTTPS)
├── docker-compose.local.yml  # Publica a API em localhost:8000
├── .env.example
└── requirements.txt
```
