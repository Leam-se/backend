"""Single source of truth for plans and prices. Prices defined in BRL, converted per currency."""

RATES = {"brl": 1.0, "usd": 0.18, "eur": 0.16, "aoa": 160.0}
CURRENCY_BY_COUNTRY = {"BR": "BRL", "AO": "AOA", "US": "USD"}
EURO_COUNTRIES = {"PT", "ES", "FR", "DE", "IT", "NL", "BE", "IE", "AT", "FI", "GR", "LU", "SK", "SI", "EE", "LV", "LT", "CY", "MT", "HR"}


def currency_for(country: str | None) -> str:
    if not country:
        return "USD"
    c = country.upper()
    if c == "OTHER":  # "Outro país" in onboarding sees prices in euro
        return "EUR"
    if c in EURO_COUNTRIES:
        return "EUR"
    return CURRENCY_BY_COUNTRY.get(c, "USD")


# product -> plans. prices: list of (interval, brl_amount)
PLANS = [
    {"product": "link_bio", "plan_id": "pro", "name": "Link na Bio PRO", "tagline": "Para quem vende pela bio",
     "features": ["Até 5 páginas independentes", "Todas as redes sociais", "Catálogo de produtos com PIX",
                  "Formulários de leads", "Vídeos do YouTube e botões com imagem", "Cores livres e domínio próprio"],
     "highlight": True, "prices": [("month", 10), ("year", 50)]},
    {"product": "chatbot", "plan_id": "inicial", "name": "Inicial", "tagline": "Comece a automatizar",
     "features": ["1 atendente / 1 fluxo", "Até 300 atendimentos/mês", "Webchat e WhatsApp"],
     "prices": [("month", 20), ("year", 192)]},
    {"product": "chatbot", "plan_id": "intermediario", "name": "Intermediário", "tagline": "Pouco limitado",
     "features": ["Até 5 fluxos ativos", "3 atendentes", "2.500 atendimentos/mês"],
     "highlight": True, "prices": [("month", 99), ("year", 950)]},
    {"product": "chatbot", "plan_id": "ilimitado", "name": "Ilimitado", "tagline": "Sem limites",
     "features": ["Fluxos ilimitados", "Atendentes ilimitados", "Disparos e integrações completas"],
     "prices": [("month", 199), ("year", 1910)]},
    {"product": "marketing", "plan_id": "mensal", "name": "Plano Mensal", "tagline": "Flexível, cancele quando quiser",
     "features": ["Conexão com 5 redes sociais", "Kanban e calendário de posts", "Agendamento ilimitado"],
     "prices": [("month", 50)]},
    {"product": "marketing", "plan_id": "anual", "name": "Plano Anual", "tagline": "Economize 50% vs. mensal",
     "features": ["Tudo do mensal", "12 meses por menos de 6", "Suporte prioritário"],
     "highlight": True, "prices": [("year", 299)]},
    {"product": "assinatura_docs", "plan_id": "semanal", "name": "Passe Semanal", "tagline": "Assinaturas rápidas de documentos",
     "features": ["Envio de documentos", "Assinatura desenhada ou digitada"],
     "prices": [("week", 10)]},
    {"product": "assinatura_docs", "plan_id": "mensal", "name": "Plano Mensal", "tagline": "Todos os requisitos liberados",
     "features": ["Envio de documentos", "Assinatura eletrônica com protocolo"],
     "highlight": True, "prices": [("month", 39)]},
    {"product": "assinatura_docs", "plan_id": "pro", "name": "Plano Pro", "tagline": "Para empresas",
     "features": ["Documentos ilimitados", "Múltiplos signatários", "Modelos de contratos prontos", "Exportação avançada"],
     "prices": [("month", 60)]},
    {"product": "rh", "plan_id": "mensal", "name": "Plano RH Mensal", "tagline": "Gestão completa de pessoas",
     "features": ["Recrutamento e ATS", "Colaboradores e organograma", "Ponto, férias e folha", "Currículos ilimitados"],
     "highlight": True, "prices": [("month", 199)]},
    {"product": "rh", "plan_id": "diario", "name": "Plano RH Diário", "tagline": "Acesso diário para criar currículos",
     "features": ["Criador de Currículos", "Até 3 currículos por dia", "Outros recursos RH no Plano Mensal"],
     "prices": [("day", 5)]},
]

PRODUCT_NAMES = {"link_bio": "Link na Bio", "chatbot": "Atendimento Chatbot", "marketing": "Marketing Digital",
                 "assinatura_docs": "Assinatura de Documentos"}


def lookup_key(product: str, plan_id: str, interval: str, cur: str) -> str:
    return f"xesma_{product}_{plan_id}_{interval}_{cur}"


def amount_cents(brl: float, cur: str) -> int:
    return int(round(brl * RATES[cur] * 100))


def all_prices():
    """Yield (plan, interval, currency, amount_cents, lookup_key)."""
    for plan in PLANS:
        for interval, brl in plan["prices"]:
            for cur in RATES:
                yield plan, interval, cur, amount_cents(brl, cur), lookup_key(plan["product"], plan["plan_id"], interval, cur)


def find_plan(product: str, plan_id: str):
    return next((p for p in PLANS if p["product"] == product and p["plan_id"] == plan_id), None)


def parse_lookup(key: str):
    for plan, interval, cur, cents, lk in all_prices():
        if lk == key:
            return plan, interval, cur, cents
    return None
