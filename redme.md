### Para rodar  (uvicorn server:app --host 0.0.0.0 --port 8000 --reload)
./venv/bin/uvicorn server:app --host 0.0.0.0 --port 8000 --reload

### Instale as dependências do projeto:(pip install -r requirements.txt)



# Adiciona todos os arquivos modificados para a área de stage (preparação)
git add .
# Cria um commit salvando as alterações com uma mensagem descritiva
git commit -m "Atualizado"
# Envia as alterações locais para o repositório remoto na branch principal (main)
git push origin main