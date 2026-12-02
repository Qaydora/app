-- =====================================================================
-- Qaydora security patch, 1 Dec 2026, Supabase project qaydora-app
-- Run ONLY AFTER the new index.html is live on qaydora.github.io/app.
-- (The new page no longer reads the code columns directly; the old page does.)
--
-- STEP 0 (read only): run this alone first and check every real owner has role = 'owner'.
--   select m.display_name, m.role, r.name
--   from members m left join restaurants r on r.id = m.restaurant_id
--   order by r.name, m.role;
-- If an owner shows role = 'staff', stop and send the result before running the rest.
-- =====================================================================

begin;

-- 1) New invoices from restaurants arrive as "uploaded" only, by the signed-in user,
--    with no figures filled in. Only admin can approve or fill amounts (update stays admin-only).
drop policy if exists inv_insert on invoices;
create policy inv_insert on invoices for insert to authenticated
  with check (
    is_admin()
    or (
      restaurant_id = my_restaurant()
      and split_part(photo_path, '/', 1) = my_restaurant()::text
      and status = 'uploaded'
      and uploaded_by = auth.uid()
      and read_auto = false
      and read_attempts = 0
      and read_error is null
      and amount_ex_vat is null and vat is null and total is null
      and invoice_date is null and supplier is null and supplier_trn is null
      and invoice_no is null and missing_reason is null
    )
  );

-- 2) Remove the duplicate read policy (identical to inv_read).
drop policy if exists inv_read_v2 on invoices;

-- 3) Hide owner_code and join_code from everyone except admin.
revoke select on table public.restaurants from anon, authenticated;
grant select (id, name, area, owner_name, monthly_fee, fee_paid, auto_read,
              vat_registered, trn, emirate, vat_first_month, created_at)
  on public.restaurants to authenticated;

create or replace function public.admin_restaurant_codes()
returns table (id uuid, join_code text, owner_code text)
language sql stable security definer set search_path = public as $$
  select r.id, r.join_code, r.owner_code
  from restaurants r
  where is_admin()
  order by r.created_at
$$;
revoke all on function public.admin_restaurant_codes() from public, anon;
grant execute on function public.admin_restaurant_codes() to authenticated;

-- 4) Staff code = photos only: documents and messages for owner and admin only.
drop policy if exists doc_all on documents;
create policy doc_all on documents for all to authenticated
  using      (is_admin() or (restaurant_id = my_restaurant() and my_role() = 'owner'))
  with check (is_admin() or (restaurant_id = my_restaurant() and my_role() = 'owner'));

drop policy if exists msg_read on messages;
create policy msg_read on messages for select to authenticated
  using (is_admin() or (restaurant_id = my_restaurant() and my_role() = 'owner'));

drop policy if exists msg_insert on messages;
create policy msg_insert on messages for insert to authenticated
  with check (is_admin() or (restaurant_id = my_restaurant() and my_role() = 'owner' and from_admin = false));

-- 5) Invoice photos: owner and admin see all photos of the restaurant; staff only the photos they sent.
drop policy if exists inv_photo_read on storage.objects;
create policy inv_photo_read on storage.objects for select to authenticated
  using (
    bucket_id = 'invoices'
    and (
      is_admin()
      or (
        (storage.foldername(name))[1] = my_restaurant()::text
        and (
          my_role() = 'owner'
          or exists (select 1 from public.invoices i where i.photo_path = storage.objects.name and i.uploaded_by = auth.uid())
        )
      )
    )
  );

commit;

-- STEP 5 (read only, check after): should list the new policies and the function.
--   select tablename, policyname, cmd from pg_policies where schemaname = 'public' order by 1, 2;
--   select proname from pg_proc where proname = 'admin_restaurant_codes';
