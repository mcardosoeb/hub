# Hub de projetos

Página estática (GitHub Pages) com os links dos meus apps. **Abre direto, sem senha.**

- Os links ficam em `data.json`, em texto aberto. Como o repositório é público, qualquer pessoa pode ver a lista.
- Adicionar, editar, reordenar e remover é feito pela própria página, que faz commit do `data.json` pela API do GitHub.
- O token do GitHub **nunca vai para o repositório**: fica só no `localStorage` do navegador onde você o configurou.

## Publicar

1. Crie um repositório no GitHub (ex.: `hub`) e envie os arquivos desta pasta:
   ```powershell
   cd hub
   git init -b main
   git add .
   git commit -m "Hub de projetos"
   git remote add origin https://github.com/SEU-USUARIO/hub.git
   git push -u origin main
   ```
2. No repositório: **Settings → Pages → Source: Deploy from a branch → `main` / `(root)`**.
3. Em ~1 minuto o hub estará em `https://SEU-USUARIO.github.io/hub/`.
   - Se quiser o link mais curto, `https://SEU-USUARIO.github.io`, chame o repositório de `SEU-USUARIO.github.io`.

## Primeiro acesso

1. Abra o link. Se ainda não existe `data.json`, o hub começa vazio.
2. Crie um token: **GitHub → Settings → Developer settings → Fine-grained tokens → Generate new token**
   - *Repository access*: **Only select repositories** → o repositório do hub
   - *Permissions → Contents*: **Read and write**
   - Defina uma validade (ex.: 1 ano).
3. No hub, ⚙️ **Configurações** → cole o token (usuário/repositório são detectados sozinhos) → Salvar.
   A partir daí, toda alteração gera um commit no `data.json`.

Em outro dispositivo (celular, etc.) qualquer um com o link **vê** os links. Para **editar** nele, cole o token uma vez nas configurações.

### Vindo da versão com PIN

Se o `data.json` ainda estiver criptografado (versão antiga), o hub pede o PIN antigo **uma única vez**, converte os projetos
para o formato sem senha e salva no GitHub (por isso, faça isso num navegador com o token configurado).
Se o navegador tinha marcado "lembrar", a conversão acontece sozinha, sem pedir nada.

## Imagens dos projetos

Cada card mostra uma **prévia gerada automaticamente a partir do site** (um "print" da página):
- Ao adicionar um projeto, a prévia é gerada sozinha em segundo plano.
- É capturada pelo [Microlink](https://microlink.io) (ou pelo [thum.io](https://thum.io), se o primeiro falhar), reduzida para 480×300
  e salva dentro do `data.json`. Assim os serviços externos só são chamados ao gerar, não a cada visita.
- Se o app estava "dormindo" no Railway e o print saiu como tela de carregamento, use **✏️ Editar → ⟳** no card
  (ou **🔄 Gerar a partir do site** no formulário) para gerar de novo.
- Também dá para **enviar uma imagem própria** no formulário do projeto.
- Se a prévia falhar, o card mostra a inicial do nome num fundo colorido.

O plano grátis do Microlink permite cerca de 50 capturas por dia, o que sobra para uso pessoal.
## Privacidade

O PIN foi removido: a lista de projetos (nomes, links e prévias) fica pública no repositório e no site.
Os apps no Railway já eram acessíveis por quem soubesse a URL deles.

Os links dos projetos são enviados ao Microlink/thum.io apenas no momento de gerar a prévia.
