# Script Control — painel em tempo real

Painel web Node.js + SQLite + Socket.IO para visualizar usuários, contar IPs únicos de forma anonimizada e bloquear/desbloquear identificadores.

## Requisitos
- Node.js 20 ou superior
- npm

## Rodar no Windows
1. Extraia o ZIP.
2. Instale o Node.js LTS: https://nodejs.org/
3. Abra o PowerShell dentro da pasta do projeto.
4. Execute:
   ```powershell
   Copy-Item .env.example .env
   notepad .env
   ```
5. No `.env`, configure `ADMIN_PASSWORD`, `SCRIPT_API_KEY` e `SESSION_SECRET` com valores fortes e diferentes.
6. Instale e inicie:
   ```powershell
   npm install
   npm start
   ```
7. Acesse http://localhost:3000

## Integração do script
O servidor disponibiliza `POST /api/script/heartbeat`.
Cabeçalhos:
- `Content-Type: application/json`
- `x-script-key: SUA_SCRIPT_API_KEY`

Corpo:
```json
{"userId":"identificador-estavel","label":"Nome exibido"}
```

Resposta permitida:
```json
{"allowed":true}
```
Resposta bloqueada: HTTP 403 com `{"allowed":false,"blocked":true,"reason":"..."}`.

**Importante:** a chave da API não deve ser colocada em uma página pública nem distribuída em um LocalScript desprotegido. Se o cliente consegue ler a chave, alguém pode copiá-la. Para um jogo Roblox próprio, faça a chamada e a decisão de autorização no servidor usando `HttpService`, com `UserId` validado pelo servidor. Para execução por executor, a integração é diferente e não é uma forma segura de impor bloqueio contra clientes que adulteram o script.

## Segurança e publicação
- O painel conta IPs distintos por HMAC; o IP bruto não é armazenado nem exibido.
- Use HTTPS em produção e defina `COOKIE_SECURE=true`.
- Troque as três chaves do `.env`; nunca envie `.env` ou `data/control.sqlite` publicamente.
- O armazenamento de sessão padrão do Express é apenas para desenvolvimento. Antes de uma implantação pública, configure um armazenamento de sessão persistente e backups.
- Hospede em um serviço Node.js que suporte WebSockets (Socket.IO), disco persistente para SQLite ou substitua SQLite por banco gerenciado.
- Proteja o painel com senha forte e limite o acesso administrativo.

## Limite atual
O painel e a API já funcionam como projeto local. Ele só exibirá usuários depois que um cliente autorizado enviar heartbeats. A integração exata com seu script depende de saber se ele roda em executor ou dentro de um jogo seu no Roblox Studio.
