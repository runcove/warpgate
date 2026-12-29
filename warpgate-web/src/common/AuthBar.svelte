<script lang="ts">
    import { faSignOut } from '@fortawesome/free-solid-svg-icons'
    import {
        Button,
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
    } from '@sveltestrap/sveltestrap'

    import { api } from 'gateway/lib/api'
    import { reloadServerInfo, serverInfo } from 'gateway/lib/store'
    import Fa from 'svelte-fa'

    const signOutUrl = '/@warpgate/api/auth/sign-out'
    let signOutForm: HTMLFormElement | undefined
    let signOutScope: HTMLInputElement | undefined

    // An ordinary form post: the answer sends the browser on, to the SSO
    // provider if need be, so no script here sees that address.
    function signOut(scope: 'all' | 'gateway') {
        if (!signOutForm || !signOutScope) {
            return
        }
        signOutScope.value = scope
        // A provider may redirect on to an address this page's policy does not
        // name, and some browsers then stop there. The sign-in here has ended
        // by then, so the page must not go on looking signed in.
        document.addEventListener(
            'securitypolicyviolation',
            event => {
                if (event.effectiveDirective === 'form-action') {
                    location.href = '/@warpgate'
                }
            },
            { once: true },
        )
        signOutForm.submit()
    }

    async function logout() {
        if ($serverInfo?.authorizedViaTicket) {
            // The sign-out form is for a sign-in, which a ticket is not.
            await api.logout()
            await reloadServerInfo()
            location.href = '/@warpgate'
            return
        }
        signOut('gateway')
    }

    function singleLogout() {
        signOut('all')
    }
</script>

{#if $serverInfo?.username}
    <div class="d-flex align-items-center">
        <form bind:this={signOutForm} method="post" action={signOutUrl} hidden>
            <input bind:this={signOutScope} type="hidden" name="scope">
        </form>

        <a href="/@warpgate/#/profile">
            {$serverInfo.username}
        </a>
        {#if $serverInfo.authorizedViaTicket}
            <span class="ml-2">(ticket auth)</span>
        {/if}

        {#if $serverInfo.localLogoutDisabled}
            <Button
                color="link"
                on:click={singleLogout}
                title="Log out everywhere"
                size="sm"
                class="p-0 ms-2"
            >
                <Fa icon={faSignOut} fw />
            </Button>
        {:else if $serverInfo.authorizedViaSsoWithSingleLogout}
            <Dropdown>
                <DropdownToggle color="link" title="Log out options" size="sm">
                    <Fa icon={faSignOut} fw />
                </DropdownToggle>
                <DropdownMenu right={true}>
                    <DropdownItem on:click={logout}>
                        <Fa icon={faSignOut} fw />
                        Log out of Warpgate
                    </DropdownItem>
                    <DropdownItem on:click={singleLogout}>
                        <Fa icon={faSignOut} fw />
                        Log out everywhere
                    </DropdownItem>
                </DropdownMenu>
            </Dropdown>
        {:else}
            <Button
                color="link"
                on:click={logout}
                title="Log out"
                size="sm"
                class="p-0 ms-2"
            >
                <Fa icon={faSignOut} fw />
            </Button>
        {/if}
    </div>
{/if}
