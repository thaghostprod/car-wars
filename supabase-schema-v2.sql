-- CAR WARS v2: venditori, approvazione admin, segnalazioni, verificati
-- Da incollare in Supabase > SQL Editor ed eseguire una volta.
-- Dopo l'esecuzione: Authentication > Users > crea/usa l'utente admin,
-- poi imposta il suo ruolo con l'UPDATE in fondo (sostituisci l'email).

alter table public.annunci add column if not exists seller_id uuid;
alter table public.annunci add column if not exists seller_name text default '';
alter table public.annunci add column if not exists city text default '';
alter table public.annunci add column if not exists gearbox text default '';
alter table public.annunci add column if not exists status text not null default 'approved'
  check (status in ('pending','approved','rejected'));
alter table public.annunci add column if not exists verified boolean not null default false;

create table if not exists public.profiles (
  id uuid primary key,
  email text,
  role text not null default 'seller' check (role in ('seller','admin')),
  verified boolean not null default false,
  created_at timestamptz not null default now()
);
alter table public.profiles enable row level security;

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;

-- Profili: ognuno legge/crea il proprio; admin legge tutti
drop policy if exists "profilo proprio lettura" on public.profiles;
create policy "profilo proprio lettura" on public.profiles for select
  using (id = auth.uid() or public.is_admin());
drop policy if exists "profilo proprio creazione" on public.profiles;
create policy "profilo proprio creazione" on public.profiles for insert
  to authenticated with check (id = auth.uid() and role = 'seller');
drop policy if exists "admin aggiorna profili" on public.profiles;
create policy "admin aggiorna profili" on public.profiles for update
  to authenticated using (public.is_admin()) with check (public.is_admin());

-- Crea profilo automaticamente alla registrazione
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email) values (new.id, new.email)
  on conflict (id) do nothing;
  return new;
end; $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- Annunci: pubblico vede solo approvati; proprietario e admin vedono tutto
drop policy if exists "annunci leggibili da tutti" on public.annunci;
drop policy if exists "annunci approvati pubblici" on public.annunci;
create policy "annunci approvati pubblici" on public.annunci for select
  using (status = 'approved' or seller_id = auth.uid() or public.is_admin());

drop policy if exists "admin inserisce annunci" on public.annunci;
drop policy if exists "venditore inserisce in attesa" on public.annunci;
create policy "venditore inserisce in attesa" on public.annunci for insert
  to authenticated
  with check (public.is_admin() or (seller_id = auth.uid() and status = 'pending'));

drop policy if exists "admin modifica annunci" on public.annunci;
drop policy if exists "proprietario o admin modifica" on public.annunci;
create policy "proprietario o admin modifica" on public.annunci for update
  to authenticated
  using (public.is_admin() or seller_id = auth.uid())
  with check (public.is_admin() or (seller_id = auth.uid() and status = 'pending'));

drop policy if exists "admin elimina annunci" on public.annunci;
drop policy if exists "proprietario o admin elimina" on public.annunci;
create policy "proprietario o admin elimina" on public.annunci for delete
  to authenticated using (public.is_admin() or seller_id = auth.uid());

-- Segnalazioni anti-spam/truffe
create table if not exists public.segnalazioni (
  id bigint generated always as identity primary key,
  annuncio_id bigint references public.annunci(id) on delete cascade,
  motivo text not null check (char_length(motivo) between 3 and 500),
  created_at timestamptz not null default now()
);
alter table public.segnalazioni enable row level security;
drop policy if exists "chiunque segnala" on public.segnalazioni;
create policy "chiunque segnala" on public.segnalazioni for insert
  with check (true);
drop policy if exists "admin legge segnalazioni" on public.segnalazioni;
create policy "admin legge segnalazioni" on public.segnalazioni for select
  using (public.is_admin());

-- Foto: utenti autenticati caricano (bucket foto-auto già esistente)
drop policy if exists "admin carica foto" on storage.objects;
drop policy if exists "utenti caricano foto" on storage.objects;
create policy "utenti caricano foto" on storage.objects for insert
  to authenticated with check (bucket_id = 'foto-auto');

-- === DA FARE UNA VOLTA: rendi admin il tuo utente (sostituisci l'email) ===
-- insert into public.profiles (id, email, role)
-- select id, email, 'admin' from auth.users where email = 'TUA-EMAIL-ADMIN'
-- on conflict (id) do update set role = 'admin';
