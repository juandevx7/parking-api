#!/usr/bin/env bash
# Roteiro de testes de segurança — Projeto Final (API REST Segura)
#
# Uso:
#   bash tests/roteiro_testes.sh                               # http://localhost:8000 (modo local)
#   BASE=https://api.parking.test bash tests/roteiro_testes.sh  # via Nginx Proxy Manager (HTTPS)
#
# Com certificado autoassinado, o script usa "curl -k" (aceita o certificado de teste).
# Rode com o banco recém-criado ou já populado: o script cria os próprios registros.

BASE="${BASE:-http://localhost:8000}"
CURL="curl -s -k"

ADMIN_USER="${ADMIN_USER:-admin}";       ADMIN_PASS="${ADMIN_PASS:-Admin@123}"
OP1_USER="${OP1_USER:-operador1}";       OP1_PASS="${OP1_PASS:-Oper1@123}"
OP2_USER="${OP2_USER:-operador2}";       OP2_PASS="${OP2_PASS:-Oper2@123}"

PASSOU=0; FALHOU=0

# Mostra o comando, o status recebido e compara com o esperado
check() {
  local descricao="$1" esperado="$2" status="$3"
  if [[ " $esperado " == *" $status "* ]]; then
    echo "  [OK]    $descricao -> $status (esperado: $esperado)"; PASSOU=$((PASSOU+1))
  else
    echo "  [FALHA] $descricao -> $status (esperado: $esperado)"; FALHOU=$((FALHOU+1))
  fi
}

login() {  # login <usuario> <senha>  -> imprime o token JWT
  $CURL -X POST "$BASE/login" -d "username=$1" --data-urlencode "password=$2" \
    | sed -E 's/.*"access_token":"([^"]+)".*/\1/'
}

status_of() {  # executa curl e devolve só o código HTTP
  $CURL -o /dev/null -w "%{http_code}" "$@"
}

echo "== API: $BASE"
echo
echo "== 0. Login (POST /login) e criação de registros"
TOKEN_ADMIN=$(login "$ADMIN_USER" "$ADMIN_PASS")
TOKEN_OP1=$(login "$OP1_USER" "$OP1_PASS")
TOKEN_OP2=$(login "$OP2_USER" "$OP2_PASS")
if [[ -z "$TOKEN_ADMIN" || "$TOKEN_ADMIN" == *detail* ]]; then
  echo "  Não foi possível fazer login. A API está rodando em $BASE? As senhas conferem com o .env?"
  echo "  Se o roteiro acabou de ser executado, aguarde 60 s: o /login fica bloqueado após 5 erros (teste 429)."; exit 1
fi
echo "  Tokens obtidos para $ADMIN_USER, $OP1_USER e $OP2_USER"

ID_OP1=$($CURL -X POST "$BASE/records" -H "Authorization: Bearer $TOKEN_OP1" \
  -H "Content-Type: application/json" \
  -d '{"license_plate":"OPA1B11","model":"Onix","color":"Prata"}' | sed -E 's/.*"id":([0-9]+).*/\1/')
echo "  $OP1_USER criou o registro id=$ID_OP1"

echo
echo "== 1. Acesso sem token -> 401 (OWASP API2 - Broken Authentication)"
check "GET /records sem token" "401" "$(status_of "$BASE/records")"
check "GET /records com token inválido" "401" \
  "$(status_of "$BASE/records" -H "Authorization: Bearer token.invalido.123")"
check "POST /login com senha errada" "401" \
  "$(status_of -X POST "$BASE/login" -d "username=$OP2_USER&password=senhaErrada")"

echo
echo "== 2. Usuário sem permissão -> 403 (OWASP API5 - Broken Function Level Authorization)"
check "$OP1_USER tenta DELETE no próprio registro" "403" \
  "$(status_of -X DELETE "$BASE/records/$ID_OP1" -H "Authorization: Bearer $TOKEN_OP1")"
check "$OP1_USER tenta listar usuários (GET /users)" "403" \
  "$(status_of "$BASE/users" -H "Authorization: Bearer $TOKEN_OP1")"

echo
echo "== 3. Acesso a registro de outro usuário -> 403 ou 404 (OWASP API1 - BOLA)"
check "$OP2_USER lê registro do $OP1_USER" "403 404" \
  "$(status_of "$BASE/records/$ID_OP1" -H "Authorization: Bearer $TOKEN_OP2")"
check "$OP2_USER altera registro do $OP1_USER" "403 404" \
  "$(status_of -X PATCH "$BASE/records/$ID_OP1" -H "Authorization: Bearer $TOKEN_OP2" \
     -H "Content-Type: application/json" -d '{"color":"Azul"}')"

echo
echo "== 4. Acesso válido -> 200 / 204"
check "$OP1_USER lista os próprios registros" "200" \
  "$(status_of "$BASE/records" -H "Authorization: Bearer $TOKEN_OP1")"
check "$OP1_USER registra a saída (PATCH)" "200" \
  "$(status_of -X PATCH "$BASE/records/$ID_OP1" -H "Authorization: Bearer $TOKEN_OP1" \
     -H "Content-Type: application/json" -d '{"exit_time":null}')"
check "$ADMIN_USER lê registro de qualquer operador" "200" \
  "$(status_of "$BASE/records/$ID_OP1" -H "Authorization: Bearer $TOKEN_ADMIN")"
check "$ADMIN_USER exclui o registro (DELETE)" "204" \
  "$(status_of -X DELETE "$BASE/records/$ID_OP1" -H "Authorization: Bearer $TOKEN_ADMIN")"

echo
echo "== 5. (Opcional) Excesso de tentativas de login -> 429 (OWASP API4)"
ULTIMO=""
for i in 1 2 3 4 5 6; do
  ULTIMO=$(status_of -X POST "$BASE/login" -d "username=$OP2_USER&password=errada$i")
done
check "6ª tentativa de login errada seguida" "429" "$ULTIMO"
echo "  (este IP fica bloqueado no /login por LOGIN_WINDOW_SECONDS segundos)"

echo
echo "== Resultado: $PASSOU passaram, $FALHOU falharam"
[[ $FALHOU -eq 0 ]]
