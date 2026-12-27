<script lang="ts">
    import {
        Alert,
        Button,
        ButtonGroup,
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
    } from '@sveltestrap/sveltestrap'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { formatDurationAsHumantime } from 'common/duration'
    import { errorStatus } from 'common/errors'
    import Loadable from 'common/Loadable.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import {
        ApiAuthState,
        ApprovalScope,
        type AuthStateResponseInternal,
        api,
        FreshSignInFromJSON,
        ResponseError,
    } from 'gateway/lib/api'
    import {
        claimAutomaticSignIn,
        freshSignInUrl,
    } from 'gateway/lib/freshSignIn'

    interface Props {
        params: { stateId: string }
    }

    let { params }: Props = $props()

    let authState: AuthStateResponseInternal | undefined = $state()
    let signInAlreadyTried = $state(false)

    let cachingGrace = $derived(authState?.webApprovalCachingGraceSeconds ?? 0)
    let cachingEnabled = $derived(cachingGrace > 0)
    let graceLabel = $derived(formatDurationAsHumantime(cachingGrace))

    async function init() {
        try {
            authState = await api.getAuthState({ id: params.stateId })
        } catch (err) {
            // The link is printed by a client and followed later, in whatever
            // browser session the user happens to have — so landing on a
            // request that has finished, or on someone else's, is ordinary.
            if (errorStatus(err) === 404) {
                throw new Error(
                    'This request is no longer waiting. It may have been answered already, timed out, or belong to a different account than the one you are signed in as.',
                )
            }
            throw err
        }
        if (authState.freshSignIn) {
            requireFreshSignIn()
        }
    }

    // The request stays pending while the person signs in again, and they
    // still authorize it themselves when they come back.
    function requireFreshSignIn() {
        if (claimAutomaticSignIn(params.stateId)) {
            signInAgain()
        } else {
            signInAlreadyTried = true
        }
    }

    function signInAgain() {
        location.assign(
            freshSignInUrl(params.stateId, authState?.freshSignIn?.ssoProvider),
        )
    }

    // The endpoints return only whether the decision was recorded, and the
    // request is no longer pending afterwards, so re-reading it would 404 on
    // any node that isn't holding the login. `window.close()` is a courtesy —
    // a browser that refuses it for a page the user opened themselves leaves
    // this showing the outcome.
    function resolved(state: ApiAuthState) {
        if (authState) {
            authState = { ...authState, state }
        }
        window.close()
    }

    async function approve(scope: ApprovalScope) {
        try {
            await api.approveAuth({
                id: params.stateId,
                approveAuthRequest: { scope },
            })
        } catch (err) {
            // The sign-in got too old while the page was open.
            if (
                authState &&
                err instanceof ResponseError &&
                err.response.status === 409
            ) {
                authState = {
                    ...authState,
                    freshSignIn: FreshSignInFromJSON(await err.response.json()),
                }
                requireFreshSignIn()
                return
            }
            throw err
        }
        resolved(ApiAuthState.Success)
    }

    async function reject() {
        await api.rejectAuth({ id: params.stateId })
        resolved(ApiAuthState.Failed)
    }
</script>

<style lang="scss">
    .identification-string {
        display: flex;
        font-size: 3rem;

        .card {
            padding: 0rem 0.5rem;
            border-radius: .5rem;
            margin-right: .5rem;
        }
    }
</style>

{#snippet rejectButton()}
    <AsyncButton
        color="secondary"
        class="d-flex align-items-center ms-2"
        click={reject}
    >
        Reject
    </AsyncButton>
{/snippet}

<Loadable promise={init()}>
    {#if authState}
        <div class="page-summary-bar">
            <h1>Authorization request</h1>
        </div>

        <div class="mb-5">
            <div class="mb-2">
                Ensure this security key matches your authentication prompt:
            </div>
            <div class="identification-string">
                {#each authState?.identificationString as char}
                    <div class="card bg-secondary text-light">
                        <div class="card-body">{char}</div>
                    </div>
                {/each}
            </div>
        </div>

        <div class="mb-3">
            <div>Authorize this {authState.protocol} session?</div>
            <small>
                Requested <RelativeDate date={authState.started} />
                {#if authState.address}
                    from {authState.address}
                {/if}
            </small>
        </div>

        {#if authState.state === ApiAuthState.Success}
            <Alert color="success"> Approved </Alert>
        {:else if authState.state === ApiAuthState.Failed}
            <Alert color="danger"> Rejected </Alert>
        {:else if authState.freshSignIn}
            <Alert color="warning">
                {#if signInAlreadyTried}
                    You still need to sign in again before you can authorize
                    this request. If that keeps failing, sign out first.
                {:else}
                    Your sign-in is too old to authorize this request. Sign in
                    again, then authorize it here.
                {/if}
            </Alert>
            <div class="d-flex">
                <div class="ms-auto"></div>
                <Button color="primary" on:click={signInAgain}>
                    Sign in again
                </Button>
                {@render rejectButton()}
            </div>
        {:else}
            <div class="d-flex">
                <div class="ms-auto"></div>
                {#if cachingEnabled}
                    <ButtonGroup>
                        <AsyncButton
                            color="primary"
                            click={() => approve(ApprovalScope.Target)}
                        >
                            Authorize & remember for {graceLabel}
                        </AsyncButton>
                        <Dropdown class="btn-group">
                            <DropdownToggle
                                color="primary"
                                caret
                                class="ps-2"
                            />
                            <DropdownMenu end>
                                <DropdownItem
                                    onclick={() =>
                                        approve(ApprovalScope.AllTargets)}
                                >
                                    Authorize for all targets & remember for
                                    {graceLabel}
                                </DropdownItem>
                                <DropdownItem
                                    onclick={() => approve(ApprovalScope.Once)}
                                >
                                    Authorize this time only
                                </DropdownItem>
                            </DropdownMenu>
                        </Dropdown>
                    </ButtonGroup>
                {:else}
                    <AsyncButton
                        color="primary"
                        click={() => approve(ApprovalScope.Once)}
                    >
                        Authorize
                    </AsyncButton>
                {/if}
                {@render rejectButton()}
            </div>
        {/if}
    {/if}
</Loadable>
