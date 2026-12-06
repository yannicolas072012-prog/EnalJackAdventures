-- Rode este arquivo inteiro no Supabase: SQL Editor > New query > Run
create extension if not exists pgcrypto with schema extensions;

create table if not exists updates(
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(title) <= 120),
  version text check (char_length(version) <= 20),
  tag text,
  body text not null check (char_length(body) <= 4000),
  link text check (char_length(link) <= 300),
  files jsonb not null default '[]' check (pg_column_size(files) < 5000000),
  created_at timestamptz not null default now()
);
create table if not exists posts(
  id uuid primary key default gen_random_uuid(),
  author text not null check (char_length(author) between 1 and 30),
  text text not null check (char_length(text) between 1 and 1000),
  created_at timestamptz not null default now()
);
-- guarda só o HASH do código Dev (o código em si não fica salvo em lugar nenhum)
create table if not exists admin_secret(hash text primary key);
insert into admin_secret values ('e8be4f48b60dd68f53311be5a4ae61ebc47e4b9e8ea88d8f7bb74764611ad92e') on conflict do nothing;

alter table updates enable row level security;
alter table posts enable row level security;
alter table admin_secret enable row level security;  -- sem políticas = ninguém lê pela API

drop policy if exists "ler novidades" on updates;
drop policy if exists "ler posts" on posts;
drop policy if exists "qualquer um posta" on posts;
create policy "ler novidades" on updates for select using (true);
create policy "ler posts" on posts for select using (true);
create policy "qualquer um posta" on posts for insert with check (true);
-- NÃO existe política de insert/delete em "updates": só as funções abaixo (com o código) mexem nela.

create or replace function is_admin(code text) returns boolean
language sql security definer set search_path = public, extensions as $$
  select exists(select 1 from admin_secret
    where hash = encode(digest(upper(regexp_replace(code, '[\s-]', '', 'g')), 'sha256'), 'hex'));
$$;

create or replace function admin_post_update(code text, p_title text, p_version text, p_tag text, p_body text, p_link text, p_files jsonb)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  if not is_admin(code) then raise exception 'Código inválido'; end if;
  insert into updates(title, version, tag, body, link, files)
  values (p_title, p_version, p_tag, p_body, p_link, coalesce(p_files, '[]'::jsonb));
end $$;

create or replace function admin_delete(code text, kind text, p_id uuid)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  if not is_admin(code) then raise exception 'Código inválido'; end if;
  if kind = 'update' then delete from updates where id = p_id;
  elsif kind = 'post' then delete from posts where id = p_id;
  end if;
end $$;
