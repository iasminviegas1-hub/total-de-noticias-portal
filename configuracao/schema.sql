-- T1 / Total de Notícias — Supabase schema, least-privilege RLS.
-- Run in the Supabase SQL Editor as the privileged project owner. Create the one
-- owner account before running the allowlist INSERT at the bottom. Never put a
-- service_role key in a browser.

begin;

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.admin_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
-- This project is intended to have exactly one owner account, never a general staff list.
create unique index if not exists admin_users_single_owner_idx on public.admin_users ((true));

create table if not exists public.articles (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  summary text not null,
  theme text not null,
  source_url text,
  source_name text,
  published boolean not null default false,
  published_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint articles_title_len check (char_length(btrim(title)) between 1 and 180),
  constraint articles_summary_len check (char_length(btrim(summary)) between 1 and 1200),
  constraint articles_theme_len check (char_length(btrim(theme)) between 1 and 80),
  constraint articles_source_name_len check (source_name is null or char_length(btrim(source_name)) <= 160),
  constraint articles_source_url_safe check (
    source_url is null or (char_length(source_url) <= 2048 and source_url ~* '^https?://[^[:space:]]+$')
  ),
  constraint articles_published_timestamp check (not published or published_at is not null)
);

create table if not exists public.tips (
  id uuid primary key default gen_random_uuid(),
  name text,
  theme text not null,
  text text not null,
  created_at timestamptz not null default now(),
  constraint tips_name_len check (name is null or char_length(btrim(name)) between 1 and 80),
  constraint tips_theme_len check (char_length(btrim(theme)) between 1 and 80),
  constraint tips_text_len check (char_length(btrim(text)) between 10 and 2000)
);

create index if not exists articles_publication_idx on public.articles (published, published_at desc);
create index if not exists tips_created_idx on public.tips (created_at desc);

-- Definer can only answer whether the current authenticated UUID is allowlisted.
-- Empty search_path and fully qualified names prevent object-shadowing attacks.
create or replace function public.is_t1_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select auth.uid()) is not null
     and exists (
       select 1 from public.admin_users au
       where au.user_id = (select auth.uid())
     );
$$;
revoke all on function public.is_t1_admin() from public, anon;
grant execute on function public.is_t1_admin() to authenticated;

create or replace function public.t1_touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;
revoke all on function public.t1_touch_updated_at() from public, anon, authenticated;
drop trigger if exists articles_touch_updated_at on public.articles;
create trigger articles_touch_updated_at
before update on public.articles
for each row execute function public.t1_touch_updated_at();

alter table public.admin_users enable row level security;
alter table public.articles enable row level security;
alter table public.tips enable row level security;

-- Reset direct grants and every existing policy on these tables, so re-running
-- cannot leave an older permissive policy behind.
revoke all on table public.admin_users, public.articles, public.tips from public, anon, authenticated;
grant usage on schema public to anon, authenticated;
do $$
declare p record;
begin
  for p in
    select schemaname, tablename, policyname
      from pg_policies
     where schemaname = 'public'
       and tablename in ('admin_users', 'articles', 'tips')
  loop
    execute format('drop policy %I on %I.%I', p.policyname, p.schemaname, p.tablename);
  end loop;
end;
$$;
grant select on table public.articles to anon, authenticated;
grant insert, update, delete on table public.articles to authenticated;
grant insert (name, theme, text) on table public.tips to anon;
grant select, delete on table public.tips to authenticated;

-- No policies at all on admin_users: client roles cannot read or provision admins.
drop policy if exists articles_read_published on public.articles;
drop policy if exists articles_admin_select on public.articles;
drop policy if exists articles_admin_insert on public.articles;
drop policy if exists articles_admin_update on public.articles;
drop policy if exists articles_admin_delete on public.articles;
drop policy if exists tips_public_submit on public.tips;
drop policy if exists tips_admin_read on public.tips;
drop policy if exists tips_admin_delete on public.tips;

create policy articles_read_published
  on public.articles for select to anon, authenticated
  using (published is true);
create policy articles_admin_select
  on public.articles for select to authenticated
  using ((select public.is_t1_admin()));
create policy articles_admin_insert
  on public.articles for insert to authenticated
  with check ((select public.is_t1_admin()));
create policy articles_admin_update
  on public.articles for update to authenticated
  using ((select public.is_t1_admin()))
  with check ((select public.is_t1_admin()));
create policy articles_admin_delete
  on public.articles for delete to authenticated
  using ((select public.is_t1_admin()));

create policy tips_public_submit
  on public.tips for insert to anon, authenticated
  with check (
    (name is null or char_length(btrim(name)) between 1 and 80)
    and char_length(btrim(theme)) between 1 and 80
    and char_length(btrim(text)) between 10 and 2000
  );
create policy tips_admin_read
  on public.tips for select to authenticated
  using ((select public.is_t1_admin()));
create policy tips_admin_delete
  on public.tips for delete to authenticated
  using ((select public.is_t1_admin()));

-- Admin membership is provisioned ONLY by privileged SQL after the owner account
-- exists. Replace UUID with the real auth.users.id; do not use an email/client UI.
-- Example (run separately as project owner):
-- insert into public.admin_users (user_id) values ('00000000-0000-0000-0000-000000000000');
-- To revoke access, privileged operator runs:
-- delete from public.admin_users where user_id = '...';

commit;
