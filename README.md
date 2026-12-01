<p align="center"><img src="docs/banner.svg" alt="cwehunt" width="100%"></p>

<p align="center"><a href="https://cwehunt.vercel.app"><b>🌐 cwehunt.vercel.app</b></a> · <a href="https://cwehunt.vercel.app/relatorio-exemplo">relatório de exemplo</a></p>

# cwehunt

Scanner de vulnerabilidades por templates para **bug bounty autorizado**, no estilo do Nuclei, escrito só com a biblioteca padrão do Python. Não precisa de `pip install` nem de API de terceiros: copie a pasta para a VPS e rode.

![relatório HTML](docs/relatorio.png)

## Por que usar

- **Todo achado vem explicado.** O relatório diz qual matcher bateu, mostra o trecho da resposta e dá o comando `curl` para reproduzir.
- **Menos falso positivo.** Antes de reportar, o cwehunt pede caminhos aleatórios ao alvo e guarda a "impressão digital" da página de erro. Se o achado parecer essa página (sites que respondem 200 para tudo), ele descarta.
- **Trava de escopo.** Sem arquivo de escopo o scan não roda. Redirects para host fora do escopo são bloqueados no meio do caminho.
- **Conservador por padrão.** Faz 5 requisições por segundo no total, usa só GET, HEAD e OPTIONS, e templates intrusivos (POST) só rodam com `--allow-intrusive`.
- **Relatórios prontos.** Gera JSON, Markdown (para colar no HackerOne ou na Bugcrowd), HTML com filtros e SARIF (GitHub Code Scanning).
- **Templates em JSON**, com CWE, descrição, correção e referências. YAML também funciona se o PyYAML estiver instalado (opcional).

## Instalar na VPS

```bash
git clone https://github.com/ticarollamas-arch/cwehunt.git
cd cwehunt
python3 -m cwehunt --validate     # Python 3.9+
```

## Usar

```bash
cp escopo.exemplo.txt escopo.txt   # coloque os hosts que o programa autoriza
python3 -m cwehunt -u https://app.exemplo.com -s escopo.txt
python3 -m cwehunt -l alvos.txt -s escopo.txt -f json,md,html,sarif -o resultados/
python3 -m cwehunt -u https://app.exemplo.com -s escopo.txt --tags exposure,cors --severity high,critical
python3 -m cwehunt -u https://app.exemplo.com -s escopo.txt --proxy http://127.0.0.1:8080 -k   # passar pelo Burp
python3 -m cwehunt -u https://app.exemplo.com -s escopo.txt -H "X-Bug-Bounty: seu-usuario"     # header exigido pelo programa
python3 -m cwehunt --list-templates
```

Rodando em segundo plano na VPS:

```bash
nohup python3 -m cwehunt -l alvos.txt -s escopo.txt -o resultados/ > scan.log 2>&1 &
```

| Opção | O que faz |
|---|---|
| `-s` | arquivo de escopo (obrigatório) |
| `-r` | requisições por segundo no total (padrão 5) |
| `-c` | threads (padrão 10) |
| `--dry-run` | mostra o que rodaria, sem enviar nada |
| `--allow-intrusive` | libera templates marcados como intrusivos |
| `-v` | mostra descartes por soft-404 e bloqueios de escopo |

## Escopo

```
app.exemplo.com        host exato
*.exemplo.com          subdomínios
10.0.0.0/24            faixa de IP
-admin.exemplo.com     exclusão (vence qualquer inclusão)
```

## Templates incluídos (18)

`.git` exposto, `.env` exposto, `.DS_Store`, backups `.zip`/`.sql`, `phpinfo`, listagem de diretório, HSTS/CSP/X-Frame-Options ausentes, CORS refletindo Origin com credenciais, open redirect, Swagger/OpenAPI, Spring Actuator, versão do servidor, cookies sem Secure/HttpOnly, enumeração de usuários do WordPress, `robots.txt` com caminhos sensíveis e introspecção GraphQL (intrusivo).

## cwehunt authz — teste de controle de acesso (BOLA/IDOR)

Os scanners de template pegam configuração errada. O dinheiro de verdade na HackerOne está em **falha de lógica**, principalmente **BOLA/IDOR** (OWASP API1): o usuário A consegue ver ou alterar dados do usuário B. O `authz` automatiza a parte repetitiva desse teste, igual ao Autorize do Burp, mas em Python puro.

Como funciona, usando **duas contas suas de teste**:

1. Navegue no app com a **conta A** e exporte o tráfego em `.har` (DevTools → aba Network → "Save all as HAR", ou exporte do Burp).
2. Rode o `authz` passando a sessão da **conta B**.
3. Ele reenvia cada requisição com a sessão de B e sem sessão nenhuma, e compara com a resposta original de A. Se B recebe o mesmo conteúdo de A, marca possível BOLA.

```bash
python3 -m cwehunt.authz_cli navegacao.har -s escopo.txt \
  --a-bearer SEU_TOKEN_A --b-bearer SEU_TOKEN_B

# com cookies em vez de token:
python3 -m cwehunt.authz_cli navegacao.har -s escopo.txt \
  --a-cookie "session=AAA" --b-cookie "session=BBB"
```

Saída:

```
[BOLA] GET /api/invoices/1001
   conta B recebeu a mesma resposta da conta A (status 200, 100% igual) — possível BOLA/IDOR
[SEM AUTH] GET /api/status
   requisição anônima recebeu a mesma resposta da conta A — endpoint sem autenticação
```

Ele só repete, com outra sessão **sua**, requisições que você mesma já fez; não burla autenticação e respeita a trava de escopo. Confirme cada achado manualmente antes de reportar: abra as duas contas lado a lado e veja se B realmente enxerga o dado de A.

## Escrever um template

```json
{
  "id": "meu-template",
  "info": {
    "name": "Painel de admin exposto",
    "severity": "medium",
    "cwe": "CWE-284",
    "tags": ["panel"],
    "description": "…",
    "remediation": "…"
  },
  "requests": [{
    "method": "GET",
    "path": ["{{BaseURL}}/admin/"],
    "matchers-condition": "and",
    "matchers": [
      {"type": "status", "status": [200]},
      {"type": "word", "part": "body", "words": ["Admin Login"]}
    ],
    "extractors": [{"type": "regex", "name": "versao", "regex": ["v([\\d.]+)"], "group": 1}]
  }]
}
```

- **Variáveis:** `{{BaseURL}}`, `{{RootURL}}`, `{{Hostname}}`, `{{Host}}`, `{{randstr}}` (aleatório por requisição, também dentro dos matchers).
- **Matchers:** `word`, `regex`, `status`, `size`, com `condition` (`and`/`or`) e `negative`.
- **`part`:** `body`, `header`, `all`, `status` ou o nome de qualquer header (ex.: `location`, `content-type`).
- **Outras opções por requisição:** `headers`, `body`, `redirects`, `stop-at-first-match`, `soft404-check`.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Os testes sobem servidores locais: um site vulnerável e um que responde 200 para tudo. Eles verificam detecção, descarte de soft-404, escopo, redirect para fora do escopo e os quatro formatos de relatório.

## Uso responsável

Use somente em alvos que você tem autorização para testar e dentro das regras do programa. Achado automático não prova impacto: confirme cada um manualmente antes de reportar.

---

Parte do **CyberHuntLab** · Ana Caroline Lamas · Licença MIT
