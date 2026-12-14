-- Esquema idempotente do Amigo Secreto (Postgres / Supabase)

create table if not exists salas (
    id uuid primary key default gen_random_uuid(),
    token_org_hash text unique not null,
    evento text not null,
    valor text,
    data_troca date,
    local text,
    nonce_sorteio text,
    sorteada_em timestamptz,
    criada_em timestamptz not null default now(),
    expira_em timestamptz not null
);

create index if not exists idx_salas_expira_em on salas (expira_em);

create table if not exists participantes (
    id uuid primary key default gen_random_uuid(),
    sala_id uuid not null references salas(id) on delete cascade,
    nome text not null,
    celular text not null,
    token_hash text unique,
    visto_em timestamptz,
    tentativas int not null default 0,
    bloqueado_ate timestamptz,
    criado_em timestamptz not null default now(),
    constraint uq_participantes_sala_celular unique (sala_id, celular)
);

create index if not exists idx_participantes_sala_id on participantes (sala_id);

create table if not exists pares (
    sala_id uuid not null references salas(id) on delete cascade,
    de_participante uuid not null references participantes(id) on delete cascade,
    para_participante uuid not null references participantes(id) on delete cascade,
    primary key (sala_id, de_participante),
    constraint chk_pares_sem_auto_sorteio check (de_participante <> para_participante)
);

alter table salas enable row level security;
alter table participantes enable row level security;
alter table pares enable row level security;
